# Self-host sessions backend: the sessions pipeline

relaycontrol does not store sessions. History in a self-hosted install is
served only by the sessions pipeline, owned by the sessions pipeline
maintainers:

- the **read API** container, which issues, rotates, revokes and verifies its
  own read tokens and serves the session views;
- the **session ingest edge** (pipeline `SERVICE=session-ingest`), which
  accepts Desktop session uploads.

One public origin serves both. The dashboard session views, the
`relay_messaging`/shared-sessions MCP reads and `POST
/api/v1/workspaces/{ws}/relayhistory/session` all go through them.

The standalone RelayHistory service and RelayAuth were removed from
self-hosted installs. relaycontrol has no other History dependency and no code
of its own for storing or indexing sessions.

## Native backend

This is the only backend. `RELAYHISTORY_BACKEND` may stay unset or be
`native`; any other value refuses startup with:

```
RELAYHISTORY_BACKEND=<value> is no longer supported: the standalone RelayHistory service and RelayAuth were removed; unset it or set native
```

### relaycontrol configuration

| Variable | Value |
| --- | --- |
| `SESSION_READ_API_URL` | Required. The read API's in-cluster HTTP(S) service URL (for example `http://relayhistory-read-api.<ns>.svc.cluster.local:8080`). The credential handoff and every read go here. |
| `SESSION_READ_API_PUBLIC_URL` | Required. Bare public HTTPS origin: the read API's `READ_API_ORIGIN` and the ingest edge's `RELAYHISTORY_INGEST_ORIGIN`. It is the read token audience, the introspection audience the edge sends as `aud`, and the `baseUrl` returned to clients. |
| `SESSION_READ_API_SECRET` | Required, at least 32 bytes (`_FILE` supported, mutually exclusive). Dedicated Control-to-reader secret for the internal handoff; never sent to clients. |
| `RELAYCONTROL_INTROSPECT_SECRET` | Required, at least 32 bytes (`_FILE` supported). Shared with the ingest edge (and relayfile), which call `POST /internal/v1/auth/introspect` with it. |
| `SELFHOST_INTROSPECT_AUDIENCES` | Optional; defaults to `SESSION_READ_API_PUBLIC_URL`. If set, it must include that origin. `GET /readyz` lists the accepted audiences. |
| `RELAYHISTORY_URL`, `RELAYHISTORY_PUBLIC_URL` | Optional aliases. Leave them unset; if set they must equal `SESSION_READ_API_URL` and `SESSION_READ_API_PUBLIC_URL`. |

Startup fails with an explicit message when any required value is missing,
when the public URL is not a bare origin, when the introspection secret is
absent, or when the audiences do not include the public origin. It also
refuses the removed variables by name when they are non-empty:

| Removed variable | Startup error |
| --- | --- |
| `RELAYAUTH_URL`, `RELAYAUTH_API_KEY`, `RELAYAUTH_API_KEY_FILE` | `<name> is no longer supported: RelayAuth was removed from self-hosted installs; unset it` |
| `RELAYHISTORY_READ_API_URL` | `RELAYHISTORY_READ_API_URL is no longer supported: the read API is configured only through SESSION_READ_API_URL, SESSION_READ_API_PUBLIC_URL and SESSION_READ_API_SECRET; unset it` |

The telemetry and readiness probe for History is
`${SESSION_READ_API_URL}/healthz`.

### Container configuration (owned by the pipeline)

| Variable | Meaning |
| --- | --- |
| `RELAYHISTORY_SELFHOST_READ_API` | `"true"` serves; anything else is dormant. |
| `RELAYHISTORY_READ_API_PORT` | Listen port, default `8080`. |
| `READ_API_ORIGIN` | `SESSION_READ_API_PUBLIC_URL`. |
| Control handoff secret | The value of `SESSION_READ_API_SECRET`. |
| Introspection settings | The relaycontrol base URL and `RELAYCONTROL_INTROSPECT_SECRET` (ingest edge). |

`GET /healthz` answers `200 {"ok":true,"enabled":true}` when serving and
`200 {"ok":true,"enabled":false}` when dormant. While dormant every other
route answers `503 not_configured`.

### Read credentials

Control authenticates the user, refuses unexchanged Desktop handoffs, checks
live workspace membership and `rth:read`, then calls the internal handoff
`POST /internal/v1/session-read/sessions` (or `/sessions/refresh`) with
`Bearer <SESSION_READ_API_SECRET>`. The body is `{ userId, orgId,
workspaceId, audience, scopes: ["rth:read"], label? }`, with `refreshToken`
instead of `label` on refresh. The caller's own token never reaches the read
API.

When `SELFHOST_RELAYGATE_PUBLIC_URL` is set, or `SESSION_READ_MINT_INCLUDE_READER_KIND=true`,
the body also carries `reader_kind`, taken from how the caller authenticated and never from
the request body: `browser` for a cookie session with no bearer, `device` for
an `sh_at_` bearer (a request with both a cookie and a bearer is `device`),
and `mcp` for every MCP read made on the person's behalf. Owner-scoped Relay Share
checks use the fixed server-side kind `share`; no request body, header or MCP
marker can select it. Relaygate records the kind
and strips it before proxying, because the read API's internal schema is
strict; otherwise the body is exactly as above. MCP reads that hop
over Control's public session-read route prove themselves with the
`x-relaycontrol-session-reader` header, an HMAC of a fixed string keyed by
`SESSION_READ_API_SECRET`; a cookie request ignores the header, and a bearer
without a matching header is `device`. Control validates the reply's identity, audience, read-only scope, token
format (`rth_at_read_`/`rth_rt_read_`) and expiry, and sets `baseUrl` from
configuration. Keep the internal routes off public ingress.

`SESSION_READ_MINT_INCLUDE_READER_KIND` (`true` or `false`; any other value
is a startup error) decides whether `reader_kind` is sent. Unset or empty, it
is sent exactly when `SELFHOST_RELAYGATE_PUBLIC_URL` is set; an explicit value
wins in both directions. A site that routes only the internal session read API
through relaygate, without a public relaygate URL, sets this to `true` so that
relaygate policy rules using `readerKinds` can match. With `false` (or unset
without a relaygate public URL) such rules match nothing. Set it to `true` only
when the service receiving the mint accepts or strips the field, as relaygate
does; a read API that receives it directly refuses the body.

For Relay Share behind relaygate, configure the gate to accept the `share`
reader kind on the owner-scoped proof route, publish its read policy, and then
enable Share in Control. A gate policy refusal (`relaygate_denied`) or an
unproxied proof route (`relaygate_route_not_proxied`) reports
`share_unsupported`. A policy refusal affects only that request; a missing
route holds support checks for about 60 seconds. Temporary gate or read-service failures report temporary
unavailability. Share's read credential is used only within Control.

`SESSION_READ_MINT_INCLUDE_ROLE=true` (default false) adds `role` to both
bodies: `"owner"`, `"admin"`, `"member"` or `"guest"`, the caller's organization role
from the same live membership row Control authorizes the request with, read
on every mint and refresh. A gateway in front of the read API can record it
with the minted token's owner, so a later read token maps to a role. Every
mint path sends it: the `session-read` routes, `relayhistory/session` read
mode, dashboard and MCP reads, and usage reports.

Read APIs that predate this field refuse a body with an unknown field, so the
rollout order is: first deploy a read API that accepts `role` on
`/internal/v1/session-read/sessions` and `/sessions/refresh`, then set
`SESSION_READ_MINT_INCLUDE_ROLE=true` on Control. Turning it on against an
older read API makes every mint and refresh fail with 502. To roll back, turn
the flag off first.

Dashboard reads cache one read token per caller token session (at most 5
minutes, never past the upstream expiry minus 60 s) and renew it on its own
refresh lineage. On a 401 the cached token is dropped and Control requests a
new pair once; a second 401 is an upstream error.

Each proxied read (GET and batched POST reads, and session access calls) is
aborted after `SELFHOST_SESSION_READ_TIMEOUT_MS` milliseconds, default 15000,
allowed from 1000 to 58000; a value outside that range refuses startup. A read
that runs past it answers as temporarily unavailable. Set it above the read
API's own deadline for large sessions, and below any idle timeout in front of
Control. A POST caller that names its own deadline keeps it. Read token mints
and live streams are not affected.

### `POST /api/v1/workspaces/{ws}/relayhistory/session`

- `mode: "read"`: the read API handoff, with the same credentials as
  `POST .../session-read/session`. Bearer clients receive `{ baseUrl,
  sessionId, userId, orgId, workspaceId, audience, scopes: ["rth:read"],
  accessToken, accessTokenExpiresAt, refreshToken, refreshTokenExpiresAt,
  tokenType: "Bearer" }`; browser cookie clients receive it without the
  refresh fields.
- `mode: "sync"` (the default): bearer clients holding `rth:sync` only.
  Control introspects the caller's own `sh_at_` token for the public origin
  and returns it unchanged as `accessToken`, with `{ baseUrl, accessToken,
  accessTokenExpiresAt, refreshToken: "native_ingest_no_refresh",
  refreshTokenExpiresAt, tokenType: "Bearer", scopes: ["rth:sync"], orgId,
  workspaceId }`. The expiry is the token's own expiry, capped at 15 minutes.
  Nothing is minted and no upstream is called. The ingest edge re-introspects
  the token (audience = the public origin) on every upload, so revoking or
  refreshing it cuts uploads off. `refreshToken` is a fixed placeholder: the
  edge answers `POST /v1/auth/token/refresh` with 401 `refresh_not_supported`,
  and Desktop renews through this route.

### `POST /api/v1/workspaces/{ws}/relayhistory/upload-credentials`

Direct-to-S3 session uploads. A bearer client that passes the same caller
checks as `mode: "sync"` above (live `sh_at_` token with `rth:sync`, no
unexchanged handoff, no browser cookie) gets credentials to write session
objects straight into a per-user upload inbox prefix of the pipeline bucket,
plus a signed privacy witness. The ingest edge stays the fallback.

Configuration (all read once at start-up; errors name the variable only):

| Variable | Meaning |
| --- | --- |
| `SELFHOST_HISTORY_UPLOAD_DIRECT` | `off` (default), `allowlist` or `on` |
| `SELFHOST_HISTORY_UPLOAD_ALLOWLIST` | comma-separated user ids; required for `allowlist`, ignored for `on` |
| `SELFHOST_HISTORY_UPLOAD_BUCKET` | pipeline bucket |
| `SELFHOST_HISTORY_UPLOAD_REGION` (or `AWS_REGION`) | bucket and STS region |
| `SELFHOST_HISTORY_UPLOAD_KEY_ROOT` | top-level key root shared with the pipeline (default `96bulls`) |
| `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT` | optional public S3-compatible endpoint origin upload clients reach (for example a bundled MinIO); unset means AWS S3 |
| `SELFHOST_HISTORY_UPLOAD_INTERNAL_ENDPOINT` | optional endpoint Control reads privacy journals through (an in-cluster service URL); only with `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT`, defaults to it |
| `SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` (or `_FILE`) | static keys of the store's dedicated issuer user; required with `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT`, unset otherwise |
| `SELFHOST_HISTORY_UPLOAD_ROLE_ARN` | upload role Control assumes; AWS only (unset with an endpoint) |
| `SELFHOST_HISTORY_UPLOAD_KMS_KEY_ARN` | KMS key every object must be encrypted with; required on AWS; optional key id with an endpoint |
| `SELFHOST_HISTORY_UPLOAD_WITNESS_KEY` (or `_FILE`) | witness HMAC key: base64url of 32 random bytes, shared with the pipeline consumer (must decode to at least 32 bytes) |
| `SELFHOST_HISTORY_UPLOAD_MAX_OBJECT_BYTES` | per-object cap reported to clients (default 2097152, 1024 to 104857600) |
| `SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY` | `off` (default) or `on`: write a new organization's fence-authority marker while creating it (below); needs `SELFHOST_HISTORY_UPLOAD_DIRECT` and the `_REARM_*` settings |
| `SELFHOST_HISTORY_UPLOAD_REARM_NAMESPACE` / `_CRONJOB` | the serving re-arm sweeper's namespace and CronJob a pass receipt must name |
| `SELFHOST_HISTORY_UPLOAD_REARM_IMAGE_DIGESTS` / `_GIT_SHAS` | comma lists of trusted sweeper builds (`sha256:<64 hex>` / 40 hex); at least one entry |
| `SELFHOST_HISTORY_UPLOAD_REARM_LEDGER_BUCKET` | the sweeper's separate ledger bucket, when it has one |
| `SELFHOST_HISTORY_UPLOAD_REARM_MAX_AGE_SECONDS` | freshness of the sweeper pass, 60 to 1800 (default 1800) |

Request: `{ originId, kind: "sts" | "presigned", keys? }`. `keys` is 1 to 64
`{ key, sha256 }` objects with unique keys, required for `presigned` and
validated but ignored for `sts`. `key` is relative to `keyPrefix`: 1 to 512
characters of `/`-separated segments matching
`^[A-Za-z0-9][A-Za-z0-9._=-]{0,159}$`. Control validates only the segment
rule; the pipeline's layout under the prefix is (informative)
`o=<originId>/b=<sha256hex(batchId)[:32]>/d=<sha256hex(objectBytes)[:32]>-w<witnessSeq>.json.zst`.
`originId` is itself a key segment (`^[A-Za-z0-9._-]{1,128}$`, not
dot-leading). `sha256` is
base64 of the raw 32-byte SHA-256 of the object bytes as uploaded (the zstd
wire bytes).

Both responses lead with `contract: "relay-upload-inbox-v1"` (the sessions
pipeline's frozen upload contract).

- `kind: "sts"`: `{ contract, kind, bucket, region, endpoint, keyPrefix,
  kmsKeyId, credentials: { accessKeyId, secretAccessKey, sessionToken,
  expiresAt }, witness, witnessSeq, maxObjectBytes, refreshAfter }`.
  `endpoint` is always null (`sts` is served on AWS only). The
  session lasts 1 hour (the role chaining cap); `refreshAfter` is 10 minutes
  before expiry.
- `kind: "presigned"`: the same fields (`contract` first) without `credentials`, plus
  `urls: [{ key, url, expiresAt }]`, one presigned PUT per requested key,
  valid for at most 15 minutes; `refreshAfter` is 5 minutes before the URLs
  expire. Each URL signs `Content-Encoding: zstd`, `If-None-Match: *`,
  `x-amz-checksum-sha256: <sha256>`, the witness metadata header and, when
  `kmsKeyId` is non-null, both SSE-KMS headers, so the client must send all
  of them verbatim.

Every PUT carries `If-None-Match: *` and
`x-amz-meta-relay-witness: <witness>`, plus
`x-amz-server-side-encryption: aws:kms` and
`x-amz-server-side-encryption-aws-kms-key-id: <kmsKeyId>` only when
`kmsKeyId` is non-null. Objects over `maxObjectBytes` are refused by the
consumer.

#### S3-compatible stores

With `SELFHOST_HISTORY_UPLOAD_PUBLIC_ENDPOINT` set:

- `endpoint` in the response is the endpoint origin, and clients build
  path-style URLs `<endpoint>/<bucket>/<key>` (presigned URLs already are).
- `kmsKeyId` may be null; then no SSE headers are signed and the client must
  not send them.
- `kind: "sts"` answers 501 `unsupported_by_backend`; clients request
  `presigned`.
- URLs (and journal reads) are signed with the dedicated issuer user's keys
  from `SELFHOST_HISTORY_UPLOAD_ACCESS_KEY_ID` /
  `SELFHOST_HISTORY_UPLOAD_SECRET_ACCESS_KEY` (or `_FILE`), required with the
  public endpoint. Only the upload issuer uses them, so the process-wide AWS
  credential chain is untouched. The user must be allowed to PUT under `<keyRoot>/.upload-inbox/` and GET
  `<keyRoot>/.admission-inbox/*/privacy-journal.json`. Because one key
  signs every user's URLs, the per-user prefix is enforced by Control
  choosing the signed key, not by a session policy.
- The store must honour `x-amz-checksum-sha256`, conditional
  `If-None-Match: *` PUTs and `x-amz-meta-*` metadata (recent MinIO does).

Key layout: `<keyRoot>/.upload-inbox/<org>/v1/ws=<ws>/u=<userHash>/`,
where `<ws>` is the pipeline's layout component of the workspace id and
`<userHash>` is the pipeline's admission user hash (the first 32 hex of
sha256 of `["admission-user-v1", ws, user]` as JSON), the same hash as the
user's admission inbox directory. STS `SourceIdentity` is `u_<userHash>`; the
raw user id never reaches AWS. `.upload-inbox` is distinct from the
pipeline's `.admission-inbox` (privacy journals) and from the unrelated
non-dotted `upload-inbox/v1` root.

Witness: `witness` is opaque to clients. Control reads the user's privacy
journal (`<keyRoot>/.admission-inbox/<org>/v1/ws=<ws>/m=srv_<userHash>/privacy-journal.json`;
missing means seq 0, unreadable or invalid fails closed with 503) and signs
`{ v: 1, org, ws, user, seq, exp }` as `v1.<payload>.<mac>`: `<payload>` is
unpadded base64url of that JSON (in that key order) and `<mac>` is unpadded
base64url of HMAC-SHA256 under the decoded witness key bytes over
`"relay-upload-witness-v1\n" + <payload>`.
The consumer verifies it before admitting an uploaded object, so an object
uploaded before a privacy change (a higher journal seq) is not admitted
silently. `witnessSeq` is that same seq as a plain field; clients name their
object key with it.

Session policy (inline on AssumeRole, so the credentials can do no more than
this even if the role allows more): `s3:PutObject` and
`s3:AbortMultipartUpload` on `arn:aws:s3:::<bucket>/<keyPrefix>*` only when
`s3:x-amz-server-side-encryption` is `aws:kms`, the KMS key id is the
configured key and `s3:if-none-match` is present (create only); and
`kms:GenerateDataKey` on the key only for that object prefix.

Operator IAM requirements:

- Control's own role needs `sts:AssumeRole` and `sts:SetSourceIdentity` on
  the upload role, and `s3:GetObject` on
  `<keyRoot>/.admission-inbox/*/privacy-journal.json`.
- The upload role trusts Control's role (including `sts:SetSourceIdentity`).
  Because this is role chaining, sessions are capped at 1 hour.

Responses: 404 `history_upload_direct_off` means direct uploads are off for
this caller (the feature is off, or the caller is not allowlisted; the two
are indistinguishable) and the client falls back to the ingest edge.
Authentication and authorization refusals are always 401/403, never 404:
401 `unauthorized`, 403 `forbidden` (browser cookie) and 403
`handoff_not_exchanged`. Also 400 `invalid_request` / `invalid_tenant`, 429
`rate_limited` (12 per user/workspace per minute), 501
`unsupported_by_backend` (`kind: "sts"` against an S3-compatible endpoint;
request `presigned`), and 503
`upload_credentials_unavailable` / `privacy_journal_unavailable` (fall back
to the ingest edge).

Open item: the `s3:if-none-match` session-policy condition must be proven
against AWS before an operator sets `SELFHOST_HISTORY_UPLOAD_DIRECT=on`; run
`allowlist` first.

#### New-organization fence authority

The ingest edge admits an organization's direct uploads only once its
marker `<keyRoot>/.ledger/fence-authority/<org>.json` exists. Existing
organizations get it from the protected backlog-ops `marker-execute` run.
With `SELFHOST_HISTORY_UPLOAD_ORG_FENCE_AUTHORITY=on`, Control writes the
marker of an organization it creates (bootstrap, self-serve, personal at
sign-in, and `POST /api/v1/organizations`) inside the creating transaction,
after the INSERT and before COMMIT
(`src/history-upload/fence-authority.ts`, relayhistory-pipeline#627).
Imported and existing organizations never get one this way.

Until COMMIT the new id exists only in that transaction, so no desktop,
credential, privacy journal, legacy admission, queued work, erase or reset
can name it: that, not a SQL snapshot, is the empty-ledger proof, and it
holds through publication. On top of it Control checks, in order, and skips
(commits the organization without a marker, so it stays gated and takes the
protected process) on any doubt:

1. the marker key: a valid marker for the org is verified and kept; anything
   else is left alone;
2. no object version or delete marker under `<keyRoot>/<org>/`,
   `<keyRoot>/.admission-inbox/<org>/` or `<keyRoot>/.upload-inbox/<org>/`,
   judged only from a complete ListVersionsResult that echoes the requested
   prefix with an explicit `IsTruncated` false (anything else fails closed).
   The body must be strict UTF-8 (no byte-order mark) and well-formed XML 1.0:
   an optional declaration exactly `version="1.0"`, encoding UTF-8 if given,
   standalone `yes` or `no` if given; every character, raw or by numeric
   reference, an XML 1.0 `Char`; no `]]>` in text; no comments, CDATA,
   DOCTYPE or processing instructions;
3. no deployment-wide stop (`.ledger/fence-authority/.stop.json`);
4. a fresh, clean, full pass receipt of the configured sweeper
   (`SELFHOST_HISTORY_UPLOAD_REARM_*`) in the org's own scope or `.all`,
   judged exactly as the pipeline's `freshSweeperPass` judges it and re-judged
   at the instant the doc carries. Control only reads receipts.

Then one create-only PUT (`If-None-Match: *`, SSE-KMS with the configured
key) of the pipeline's exact doc, read back byte for byte. A PUT whose result
is unknown (timeout, 5xx, unreadable or mismatched readback, an unexplained
lost race) refuses the creation with 503 (`not_ready` on identity routes,
`org_fence_authority_uncertain` on `POST /api/v1/organizations`) and rolls
it back, because the write could still land after writers exist. Each
attempt logs `history_upload.org_fence_authority` with the outcome
(`written`, `present`, `skipped_*`, `failed`, `uncertain`), the organization
id and a reason code.

Before an operator turns it on (pipeline owners' review on
relayhistory-pipeline#627; none of this is done yet):

- evidence, from serving revisions and config, that `INGEST_S3_FENCE_MIRROR`
  is on in every serving Worker (`controlMirror`; it defaults off), and that
  every legacy admission route refuses an org that has a marker
  (`workerHttpAdmission`). Control cannot check either;
- the sessions-account bucket and KMS key policy statements, in a
  relayhistory-pipeline `stacks/aws/transcript-store.ts` companion change with
  tests, plus the Control-side grant (enterprise-onboarding);
- an isolated end-to-end proof: a Control-written marker through first
  admission, the re-arm sweeper, legacy refusal and the mirror and reset
  checks.

Rollback: set the flag `off`. Markers already written stay (nothing deletes
them); those organizations keep uploading directly. Org ids are random UUIDs
minted per attempt; an id from a rolled-back attempt is never reused.

Control's process role needs, on the Locker bucket only: `s3:PutObject` on
`<keyRoot>/.ledger/fence-authority/*.json` with `s3:if-none-match` present
and the SSE-KMS key pinned (deny the dot-named `.stop.json` and
`.ledger-home.json`); `s3:GetObject` there and on
`<keyRoot>/.ledger/rearm-sweeper/passes/*`; `s3:ListBucket` and
`s3:ListBucketVersions` limited by `s3:prefix` to exactly the three org
prefixes above with a UUID-shaped org id (refusing any nested or dot-leading
prefix); `kms:GenerateDataKey` (marker
ARNs, via S3) and `kms:Decrypt` (via S3). No `DeleteObject`, no write under
`.ledger/rearm-sweeper/`, no write anywhere else.

## Served views

The read API serves the recall contract that `src/sessions/routes.ts`
proxies: `GET /v1/sessions`, `/v1/sessions/activity`,
`/v1/sessions/:id/events`, `/v1/sessions/:id/live` (server-sent events),
`/v1/events?session=&q=`, `/v1/sessions/:id/turns`,
`/timing`, `/metadata`, `/catalog`, `/summary`, `/v1/sessions/titles`,
`/v1/delivery/records`. Every read is a GET with the read token as `Bearer`
and `workspace=` set to the authorized workspace; the response must attest the
workspace through `X-Relayhistory-Workspace-Id`.

Views the backend does not serve (for example `/v1/sessions/output` and
`/v1/digest/daily`) answer `501 unsupported_by_backend` with a reason. A backend
may also refuse a page it cannot answer completely with 501; Control preserves
that refusal instead of converting it into results.

A successful 200 may instead explicitly report incomplete coverage. Workspace
session lists (including agent lists) and transcript search preserve
`incomplete: {reason: "session_partial"}` (or
`"session_partial_unbounded"`) on dashboard lists/search and MCP search results,
including empty and cursor pages. HTTP lists/search also derive
`X-Sessions-Read-Incomplete` from that reason. Excluded session IDs/counts and
arbitrary upstream headers are never forwarded as coverage metadata. A valid
header-only reason is retained; conflicting, unknown or malformed indicators
fail through the normal backend-error path instead of appearing complete.
Complete pages have no added field or header. MCP focus/context reads refuse
partial pages with an explicit incomplete-coverage message rather than claiming
a complete transcript window. A 200 without a coverage indicator keeps the
existing response shape; Control does not add an inferred completeness claim.

How relaycontrol answers each upstream outcome on the dashboard session
routes (`/cloud/api/v1/workspaces/{ws}/sessions...`):

| Upstream | relaycontrol |
| --- | --- |
| 200, workspace attested | 200 with the view |
| 501 (any route) | `501 {"error":"unsupported_by_backend","reason":<upstream reason>,"message":"The configured session backend does not serve this view"}`, `Cache-Control: no-store`. `reason` is the upstream top-level `reason`, nested `error.reason`, nested `error.code`, or legacy `error` string, in that order; otherwise `unsupported_by_backend`. Upstream messages are not forwarded. The cached token is kept. |
| 400 on an agent-filter read | A nested `error.code` beginning with `agent_` is preserved as a 400 refusal; its explanatory reason and message are not forwarded. Other 400s remain upstream failures. |
| 404 on catalog (unknown session) | 200 empty catalog `{catalog:null,parents:[],children:[],commitLinks:[],truncated:false}` |
| 404 on timing | 200 `{timing:null}` |
| 404 on summary | 200 `{summary:{status:"empty",kind:"short",state:null}, title}` |
| 501 or 404 on the summary route's titles read | the summary as without it, with `title: null` |
| 401 | cached token dropped, one new handoff and retry |
| 410 | `410 {"error":"cursor_expired"}`: the client restarts from the first page |
| 503 (dormant or refusing, for example a fenced or buffered session) | `503 {"error":"relayhistory_session_failed","stage":"read","upstreamStatus":503}`, retryable. A validated upstream error code can also appear as `reason`. The cached token is kept. A numeric (delta-seconds, at most 6 digits) upstream `Retry-After` is passed through. All other forms are dropped. |
| read timed out before headers or while reading a body (including 501, agent-filter 400 and 503 errors) | `503 {"error":"relayhistory_session_failed","stage":"read","upstreamStatus":null}`, retryable, without `Retry-After` |
| missing or different workspace attestation | `502 {"error":"relayhistory_session_failed","stage":"read","upstreamStatus":<status>}`. No upstream body or `Retry-After` |
| other failures (including an unreachable read API) | `502 {"error":"relayhistory_session_failed","stage":"read","upstreamStatus":<status or null>}`. No retry, upstream body or `Retry-After` |

The six-digit limit applies to dashboard reads. Live stream refusals retain
their separate four-digit limit.

### Summary title

`GET .../sessions/{id}/summary?source&kind=short` answers
`{summary, title}`. `summary` is unchanged. `title` is the session's cached
brief title from `/v1/sessions/titles?key=<source>:<id>` (read API
`READ_API_BRIEF_TITLES_WORKSPACES`, migration 20261105043000), read at the
same time as the summary on the same read token. The read API serves the latest stored
title whatever the brief's status or freshness, so it can come with an
`empty` summary, it is not guaranteed to reflect the latest revisions, and it
may be a migrated legacy title; no generation time comes with it. It is
`null` when there is none, when the titles read answers 501 (including a
workspace off the titles allowlist) or 404, or when `source` is not a harness
name. The summary's own outcome is decided first. A malformed or unattested
titles page is a 502, and other titles failures answer as the summary's
would (503 retryable, otherwise 502). The MCP `get_session_summary` tool is
unchanged.

Handoff failures report `stage: "exchange"` the same way. Redirects are
refused and never followed. The MCP shared-sessions tools report a 501 as an
unsupported view, a 410 as an explicit restart instruction, and any other
non-200 read as their usual "unavailable" tool error.

There is one session reader here, so Control has no "empty within this
workspace" marker. Every read is already scoped to the authorized workspace
and an empty page is answered as an empty page.

`SESSION_READ_API_MCP_READS=true` additionally gives MCP its own per-user read
pair through Control for native user sessions (see the README). By default
MCP reads use the same dashboard path above. Both paths use the read API, so cursors stay valid
whichever one is selected. `SESSION_READ_API_POINT_SUMMARY_WORKSPACE`, when set
to one workspace UUID, selects the per-user pair for that workspace's native
MCP point summaries only. Staff, Desktop and OAuth grants always use the
workspace reader (see [Authority and failures](session-summaries.md#authority-and-failures)).

## Session access

When the read API is relaygate, a session access administrator can see and
change who may read one session. relaygate holds the policy and decides who
is an administrator; Control stores nothing for it (no migration). It is on
only when both hold: read token mints carry the reader kind
(`SESSION_READ_MINT_INCLUDE_READER_KIND=true`, or unset with
`SELFHOST_RELAYGATE_PUBLIC_URL` set), and `SESSION_READ_API_MCP_READS=true`.
The session read API URL must be relaygate's sessions listener; a
sessions-only install without a public relaygate URL qualifies. Otherwise the
MCP tools are not listed and the routes answer
`404 session_access_not_configured`.

relaygate lets a session access administrator manage the whole card. It also
lets the Control user who owns the session list it and add or remove
directory-group read grants, and nothing else: not the mode, the per-person
grants, policy groups, the owning group, the label, reset, or history. An
administrator can manage a session they cannot themselves read. Anyone who is
neither an administrator nor that owner gets the 403 answer
(`not_access_admin`) whether or not the session exists. An administrator gets
404 (`not_found`, "Session not found.") only for a session id relaygate does
not know. The owner of a session relaygate does not know is in that same 403.

Surfaces:

| MCP tool (group `session_access`) | Dashboard route (`/cloud` cookie or bearer) | relaygate |
| --- | --- | --- |
| `get_session_access` | `GET /api/v1/workspaces/{ws}/sessions/{id}/access` | `GET /v1/sessions/{id}/access` |
| `set_session_access` | `PATCH .../access` | `PATCH /v1/sessions/{id}/access` |
| `reset_session_access` | `POST .../access/reset` | `POST /v1/sessions/{id}/access/reset` |
| `get_session_access_history` | `GET .../access/history?after=&limit=` | `GET /v1/sessions/{id}/access/history` |
|  | `GET`, `POST` and `DELETE .../access/groups` | the current ACL, after publishing the workspace directory |

The card (`get_session_access` and `GET .../access`) also carries `viewer`,
the caller's own powers on it, from relaygate's card `actor` (relaygate #78):
`admin` (change, reset and read history), `owner` (narrow, and share by read
with workspace groups and people) or `narrower` (a workspace owner or admin:
only remove or reduce grants). It is null when relaygate does not say, or
names anything else; a client then keeps its earlier behaviour. Write answers
do not carry it. It is not a history row's `actor`, the person who made a
change. Over MCP only `admin` can change access: `set_session_access` names no
workspace directory, so relaygate refuses an owner's change, and relaygate
grants the narrower power only to a desktop or browser sign-in, never to
reader kind `mcp`. An owner shares from the dashboard or desktop.

### Share a session with a workspace group

`GET`, `POST` and `DELETE /api/v1/workspaces/{ws}/sessions/{id}/access/groups`
share one session with one workspace directory group. Tags grant no read.
Organization teams grant no read. A session may be shared with several groups.
Each call changes one group: Control reads the current ACL, adds or removes
that one `{gid, perm: "r"}`, and sends relaygate the full replacement at the
current version. It does not change the mode or the per-person list. The
session stays closed to everyone else only when its mode already says so.

Control asks relaygate whether the caller may administer this session before
it reads the workspace directory or publishes it. Relaygate allows a session
access administrator, or the Control user who owns the session in this
workspace. That check does not say whether the session or the group exists. A
denial does not publish.
Before the write, Control publishes the workspace directory
(`PUT /internal/v1/directory` on the session read API, with the issuer secret)
and reads the gid relaygate allocated. Relaygate owns that gid. The ACL write
names that authenticated workspace and the directory version just read.
Relaygate compares the version in the same transaction as the ACL write. It
does not take the session's workspace from that write. Before the write it
reads the session metadata from the read API with the caller's credential
for that workspace. When relaygate signs upstream reads, that request
carries `X-Relaygate-Assertion`. The fallback service token is not used, so
one service token cannot attest a second workspace. A 200
establishes that the session exists in that org, workspace and session. The
response header `x-relayhistory-workspace-id` repeats the verified token
workspace and must match this workspace. It does not prove the session id is
unique across workspaces. Relaygate stores the binding only in the same
transaction as a successful ACL write, after the version and lease checks. A
stale or expired write stores nothing. A missing scoped read, or a binding
already committed for another workspace, is refused and the session is not
changed. A later person or device read returns only that bound workspace's
copy. Direct reads, lists, and searches drop a copy whose workspace evidence
is missing or names another workspace. Directory gids from another workspace
do not grant the read. Aggregates that require every owned session to be
readable stay refused while those sessions are bound to more than one
workspace. If that metadata read fails, the answer is 503 and the session is not
changed. A
newer directory is 409 `directory_stale` and the session is not changed. A
new or changed grant from a snapshot whose lease has ended is 409
`directory_expired` and the session is not changed. Publish the directory
and retry the grant. Removing a grant, including a reset, still succeeds
after the lease ends. If the
directory cannot be published, the answer is 503 `directory_unavailable` and
the session is not changed. A group that is not an active directory group
cannot be granted (404 `unknown_group`). Removing a share accepts an active
or tombstoned group. Each retired share can be removed on its own. Granting
the same group again does not write.

The response is `{ access, groups }`. `groups` lists the directory groups
currently on the ACL: `{ groupId, group_id, display_name, gid, perm, state }`.
`groupId` remains the share request key; `group_id` and `display_name` support
Desktop labels. A legacy unnamed group uses its ID as the display name, and a
tombstoned group retains its saved name on GET. A desktop label reads
`shared with` plus `display_name`, and removing that label is the DELETE.
relaygate allows this route for a session access administrator or the
Control user who owns the session in this workspace. The owner can list, add,
and remove directory read grants here. The same access PATCH also sets mode,
per-person grants, policy groups, the owning group, and the label; this route
does not let the owner change those, and it does not let the owner reset the
policy or read its history. A person who can read the session only through a
group share cannot share it further. Anyone else receives 403 whether or not
the session exists. People who later join the group
inherit the read once a snapshot that includes them is published and its
lease is open. Removing a person changes Control's directory rows and
advances Control's directory version. The admin API immediately publishes a
new snapshot when the read API is configured; periodic renewal retries failed
publication. Until a newer snapshot is published, relaygate keeps enforcing the
previous one. A removed member, and an agent acting for them, loses the read
when that newer snapshot is published and enforced, or when the
already-published snapshot's lease ends, whichever comes first. Relaygate
grants nothing from a published snapshot whose `validUntil` is missing or
past. That expiry needs no newer snapshot and no further share. A publish at
the same directory version leaves `validUntil` unchanged: matching bytes are
unchanged, and different bytes are rejected. Extending the lease takes a
newer directory version. Control republishes each enabled workspace about
every 10 seconds with the same issuer-secret PUT, without an access-admin
call, and only when the read API URL and secret are set. The snapshot
advances the directory version 30 seconds after it was issued, and publishing
that newer version extends the lease. A failed renewal does not extend the
lease. Reads stop when the published lease ends.

Every upstream call carries the acting person's own read token, minted for
that person with reader kind `mcp` (tools), `browser` (cookie) or `device`
(bearer); never a workspace credential, the Control token or the issuer
secret. The tools are offered only on a person's own session: not on an OAuth
connection, a Desktop provider credential, a staff read grant or a workspace
agent identity token. A cookie-carried PATCH or POST needs an allowed Origin
(`403 csrf_rejected`).

Changing access:

- A dashboard PATCH from anyone relaygate does not confirm as a session access
  administrator names the caller's authenticated workspace (`workspaceId`)
  and the workspace directory version Control has just published
  (`expectedDirectoryVersion`), the same way a group share does. Relaygate
  lets the session owner and a `sessionAccessNarrowers` member (with the usual
  policy, a workspace owner or admin) change access only with both, and a
  narrower may only narrow: remove or reduce per-person and group grants and
  clear mode bits. Neither is taken from the client: a body naming either is
  400 `invalid_request`. Control first reads the card, then makes the same
  administrator check as the read audit export (the admin-only
  `GET /v1/sessions/{id}/access/history`, one row). A confirmed
  administrator's change is sent without either field, so it binds the
  session to no workspace. No answer to that check (lost, 401 or 5xx) is 503
  `session_access_unavailable` and nothing is published or written; any other
  answer names them. A caller refused the
  card publishes nothing. One who sees the card publishes the directory before
  relaygate decides the change, so a refused widening has still published it.
  A workspace without a directory gets an empty one, as for the Private
  audience. A newer directory is 409 `directory_stale`; a directory that
  cannot be published is 503 `session_access_unavailable`; in both the session
  is not changed. A session relaygate cannot attest in this workspace, or one
  bound to another, is 400 `invalid_request` with a message saying so. A
  narrower's reset and history read are 403 `not_access_admin`.
- `mode` is three digits (owner, group, other), each 0, 2, 4 or 6. `"000"`
  with `r` entries restricts reading to those entries.
- `members` (emails) and `groups` (`{gid, perm}`), when given, **replace** the
  current per-person and group lists. They are not merged: send every entry
  that should remain. At most 64 each; `perm` is `r`, `w` or `rw`.
- Emails resolve to current members of the workspace's organization, case
  insensitively. An email that names no member, a member of another
  organization, or more than one user refuses the whole change
  (`unknown_members`, listing the emails) and nothing is sent. Only user ids
  go upstream, never an email or a name.
- `label` is null or 1 to 24 letters, digits, spaces, dots, underscores or
  hyphens.
- `reason` (1 to 200 characters, no control characters) is required on every
  change and reset, and is kept in relaygate's audit history. Never put
  session content in it.
- Without an expected version Control reads the current version first and
  sends it; relaygate always receives `expectedVersion` and `reason`.

Reads show per-person entries with email and name for current members; a user
who is no longer a member is shown as `member: false` (with the user id only)
so the entry can be removed. History rows are oldest first, `limit` 1 to 200
(default 50), with `next_after` / `nextAfter` for the next page.

Each history row keeps relaygate's `actor_id` (its internal agent id) and
`actor_name` as recorded, and adds `actor`. relaygate records a Control person
as `actor_name` `ctl:<userId>`; that user id resolves like a grant, to
`{user_id, email, name, member: true}` (`userId` on the route) for a current
member of the organization or `{user_id, member: false}` otherwise. Any other
`actor_name` gives `actor: null`. The user ids in `before` and `after` resolve
the same way as per-person entries. `before` is null on a session's first
change.

Outcomes:

| relaygate or transport | Tool `outcome` | Route |
| --- | --- | --- |
| 2xx | `ok` | 200 |
| refused before sending | `invalid_request` / `unknown_members` | 400 |
| 400 | `invalid_request` | 400 |
| 403 | `not_access_admin` | 403 |
| 404 (an administrator naming an unknown session; 403 is decided first) | `not_found` ("Session not found.") | 404 |
| 409 | `conflict` with the current version, never retried | 409 `currentVersion` |
| a read lost, 401 after one retry, 5xx, unreadable body | `unavailable` | 503 `session_access_unavailable` |
| a PATCH or reset whose answer was lost, or an unreadable 2xx | `outcome_unknown` (may have applied: read again) | 504 `session_access_outcome_unknown` |

A write is sent once and never retried, including after a 401.

`GET /api/v1/capabilities` reports `session_access: true` when these routes
are configured (both settings above and a History URL). It grants nothing.

### What other surfaces show under per-session access

When read token mints carry the reader kind, reads follow each session's
policy, so surfaces that name sessions show only what the caller may read.
Each check is a read of `GET /v1/sessions/{id}/metadata` with the caller's own
read token (relaygate needs `r` on the session and its answer names the
session); relaygate has no route that answers for many ids at once. Answers
are not kept between requests, and anything not proven readable (a refusal,
a 404, a timeout, an error, an id past the bound) is treated as unreadable.

- MCP `list_team_activity`: every agent stays listed with its presence. An
  agent's declared `session_id`, `session_kind` and `session_attribution` are
  shown only when the caller can read that session; otherwise all three are
  null and the agent is treated as declaring no session, with nothing saying
  a claim was hidden. Sessions sampled for activity are proven by that read;
  at most 40 other ids are checked, 4 at a time, within the tool's existing
  deadline. A connection that does not read with a person's read token gets
  no session ids. This applies to owners and admins too: a claim is the
  agent's own declaration, never verified ownership, so no agent is exempt.
- MCP `list_relay_agents`: every agent stays listed. An agent's
  `session_id` (declared in its metadata, or synced from Desktop's
  `native_session_id`) is shown for the caller's own agents (`is_mine`), and
  for any other agent only when the same check as `list_team_activity` proves
  the caller can read that session. Otherwise the agent is listed exactly as
  it would be with no session: `session_id` and `session_attribution` are
  null, `session_kind` is the kind its metadata records (or null), and
  `session_unavailable_reason` is what a sessionless agent gets (null, or
  `enrichment_failed` / `ambiguous_sync` from the Desktop lookup), so nothing
  says a session was hidden. Only the returned page is checked: at most 40 ids, 4 at a
  time, within 5 seconds. A connection that does not read with a person's read
  token gets no session ids for other people's agents, and a failed check
  hides the id.
- Read audit export ([shared-session-read-audit.md](shared-session-read-audit.md#per-session-access)):
  an exporter that is not a session access administrator gets session ids and
  owners only for sessions it can read.
- Session hard delete ([session-erasure.md](session-erasure.md)) is unchanged:
  its target and receipt carry ids, states and counts, never a session's
  owner, title or content.

## Revocation

Control rechecks the token row on every introspection call, and the ingest
edge introspects per upload without a positive cache. Read tokens are the read
API's own: revoking a caller's Control session stops new handoffs, while an
already issued read token stays valid until its expiry or until the read API
revokes it.

## Open gap (pipeline-owned)

The current container assembly needs ClickHouse for events and search, and
requires TLS to Postgres. A Postgres-only assembly is an open follow-up that
the sessions pipeline maintainers are tracking. Until it lands, a self-host
install that wants transcripts and search must provide ClickHouse and a
TLS-enabled Postgres to the container.
