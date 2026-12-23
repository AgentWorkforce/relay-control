# Owner inbox v1 implementation and rollout

The design remains [the human decision inbox proposal](proposals/human-decision-inbox.md), including the closed design PR #440. This implementation adds human confirmation endpoints and read-only MCP review; it does not enable trusted chat callbacks, focus routing or a mobile swipe interface.

## API compatibility

`GET /api/v1/workspaces/{workspaceId}/delegates/inbox?inbox_version=1` returns the combined question/approval shape, digest, configured-origin detail link and `owner_confirmation_v1` capability. Unversioned Desktop list/answer/decision routes keep their existing contract during client migration. Only a browser session with CSRF protection or a verified Desktop bearer may prepare or confirm a decision. MCP review tools return a safe link requiring that human flow; they never receive its capability.

A confirmation lasts at most five minutes and never outlives the request. Its random secret is returned only to the human client, stored as a hash, bound to that client session, and consumed with the decision, audit and alert settlement in one transaction. A stale or expired card can leave the request pending: clients refresh the item after 409. A consumed or settled request cannot be decided twice. Cancellation is limited to the exact originating identity.

New approval requests are single use, default to 60 minutes and cap at 1,440 minutes. Version 1 questions opt into those same lifetimes. Legacy questions without `inbox_version` retain the 1–10,080 minute range and omitted expiry means no expiry. Existing stored deadlines are never shortened. Roll out the additive schema first, update clients to opt into v1, then separately announce any retirement of legacy creation. Review consent never permits reading the owner's free-text answers. There is no answer-sharing consent implementation in this version.

Creation resolves idempotency before charging the pending quota. Questions cap at 20 pending per originating agent and 200 per owner/workspace under an owner quota lock. Creation is also bounded to 40 requests per agent and 400 per owner/workspace per minute; confirmation preparation is bounded to ten per request per minute. Creation-rate retries wait one minute; the pending cap requires settlement, expiry or cancellation.

## One shared contract and CI

`contracts/owner-inbox/v1/suite.mjs` is the canonical executable contract. Both services' `source.json` pins the same full Control commit and SHA-256; Cloud's checked-in copy is a verified test artifact, not another contract authority. Service-specific fixtures use their own migrations, production stores, authorization adapters and in-memory databases. Runtime code never imports a sibling service's source or database.

The reusable `owner-inbox-parity.yml` workflow checks the pin and byte equality, then runs both adapters, including HTTP boundary tests. Trusted Control verification and the Cloud PR gate require that run to pass. Control fork PRs run the normal secret-free checks. The artifact records both exact checkout commits and the suite checksum.

Each workflow pins its counterpart by full commit hash. Keep the pinned commits reachable through dedicated refs after the candidate branches are retired. Cloud pins a Control commit containing the adapter and its tests. Control then pins the Cloud candidate, so Control's parity artifact records the final pair without requiring either commit to name itself indirectly. Update pins through review and rerun both adapters when validating a new pair.

Control is public and Cloud is private. Control's parity job requests contents-read access to Cloud through the existing GitHub App credentials. If that installation lacks access, the gate fails; do not broaden installation permissions, add credentials, skip the peer adapter, or change branch protection as a workaround. Cloud promotion CI also depends on parity. These workflow dependencies do not edit the protect-main ruleset.

The additive Control schema manifest was captured and verified with the isolated synthetic PostgreSQL 15 harness. The delivery extension adds 14 catalogue objects and changes or removes none of the prior expected objects. Cloud includes the SQL, journal entry and full generated Drizzle snapshot together. Applying either migration to a real database is outside this build authorization.

## Notification delivery dependency

Every newly created approval, regardless of severity, and urgent/blocking question creation atomically writes unique Desktop and mobile outbox rows. The worker leases bounded batches, uses stable provider idempotency keys, retries ambiguous outcomes, fences late attempts and settles alerts when an item is decided, cancelled or expired. Its transport input contains only owner/workspace/request routing IDs, destination and fixed generic text. It carries no question, actions, answer, agent name, approval reference, URL or confirmation secret, and defines no lock-screen decision action.

The mobile adapter calls the dedicated generic receiver documented in relaycast-cloud `docs/owner-inbox-alerts.md`. It requires a separately provisioned, narrowly scoped enqueue credential; it never falls back to a messaging, internal-administration or human credential. Ordinary Relaycast DM/APNs presentation is not proof of generic decision push. The receiver, matching backend adapters and physical-device proof remain rollout dependencies. The worker tests prove durable retry and payload boundaries, not delivery on a physical Desktop or iOS device.

Each backend owns a private `human_inbox_alert_producers` row for the exact workspace/owner pair. It stores the receiver scope, approved HTTPS origin, encrypted credential, expiry and revocation state. The decrypted envelope is versioned and includes that same workspace, owner, scope and origin alongside the dedicated credential. A transplanted ciphertext or changed origin fails closed. Control uses its existing encryption keyring; hosted Cloud uses its existing credential encryption helper. No public route or MCP tool creates or reads these rows. Actual credential issuance, encrypted-record provisioning and gateway grant authority verification require a separate authorized operation; no real record is written by this build.

The first attempt persists `transport_scope_id` and `transport_expires_at` on the outbox. The fixed deadline is at most one hour and is capped by both the request and producer expiry. Credential rotation within the same scope retains the identical hint body and idempotency key. A scope replacement or shortened authority deadline cannot redirect or widen a previously attempted hint. The adapter rechecks live membership, request state, producer record and exact outbox attempt after decryption waits, releases database locks before the HTTP request, refuses redirects, and accepts only the receiver's explicit 202 acknowledgement. Acceptance means a durable receiver hint, not proof that a device displayed it.

New approval creation at every severity and urgent/blocking question creation wake dispatch only after its transaction commits. Control registers a coalesced job with a ten-second recovery timer and graceful shutdown. Cloud first registers a retained Next `after` lifetime, then starts work immediately; a streaming MCP response staying open does not postpone dispatch. Its existing authenticated delegation-retention job also schedules recovery this way, so stalled delivery cannot hold up redaction or the maintenance response. Jobs process bounded batches with at most four concurrent sends and one additional coalesced pass. Their public twenty-second deadline and shutdown return even when a database adapter is stalled. An aborted underlying operation retains the single dispatch slot until it drains; repeated wakes cannot accumulate overlapping database work. Cancellation guards refuse subsequent SQL and roll back a transaction callback that resumes after cancellation. A driver operation already in progress still owns its own completion/timeout. Network failures never roll back request creation. No configured live producer means no transport call. Mobile dispatch never marks the Desktop row delivered: Desktop's local notification journal remains its own client transport.

Question detail links currently use the working human-authenticated detail API, because the existing dashboard renders approvals only. Native clients use that same endpoint to render questions. A browser question card is a separate client integration, and must be proven before replacing this detail link with a dashboard URL.

The ten-second send timeout signals cancellation while retaining the actual sink promise. It does not race away a sink still waiting on SQL. The sink also guards its database operations with that send-specific signal, so cancelled work cannot resume into later transport queries. The enclosing job's twenty-second deadline bounds its caller while the single underlying dispatch drains. A shared stalled-sink regression runs against both adapters.

## Release evidence

Keep the implementation PRs draft with `merge-train:hold` until both services' CI passes on each exact head and notification integration is proven. Send the full heads and CI results for owner approval. No merge, deployment, real-database migration or protect-main change is authorized by this implementation plan or by a passing test.

## Structured questions

An agent asks a structured question with `inbox_version: 1` and `choices`: two
to ten ordered `{id, label, description?}` objects with unique IDs (label up to
200 characters, description up to 500). A yes/no question uses
`[{"id":"yes","label":"Yes"},{"id":"no","label":"No"}]`; clients render exactly
two yes/no, approve/deny or allow/deny choices as swipe-or-tap.
`multi_select: true` lets the owner pick several choices. `allow_other: true`
lets the owner type a free-text answer: instead of a choice, or with a
multi-select, alongside them. `source` is display-only context about the asking
harness session (`harness`, and optional `session_id`, `tool`, `cwd_label`). It
grants nothing. Replaying a creation key
requires the same choices in the same order, the same flags and the same source.
Every projection, the reviewer's included, shows `choices`, `multi_select`,
`allow_other` and `source`. The request digest covers them (false flags and a
null source are left out, so free-text digests are unchanged).

The owner answers with `{choice_ids?, answer?}`. `choice_id` is still accepted
as the single-choice alias on prepare. The owner can answer through the v1 card
(`POST …/inbox/requests/{id}/confirmations` with `decision: "answer"`, then
confirm with the card digest) or through the direct answer route
(`POST …/delegates/inbox/questions/{id}`). The card digest binds the selection:
SHA-256 of the compact JSON array `["owner-inbox-v1-choice", item_digest, id]`
for one choice, `["owner-inbox-v1-other", item_digest, text]` for typed text
alone, and `["owner-inbox-v1-choices", item_digest, ids, text_or_null]`
otherwise. IDs settle in the question's order. The settled owner item and the
requester's poll (`get_owner_question`) return `choice_ids` (null until a
structured question is answered, and for free text), `choice_id` (the first of
them, for #466 compatibility), `other` for typed text, and `answer`: the chosen
labels then any typed text, joined with ", ". Reviewer reads reveal none of
them.

Migration 0148 is expand-only: nullable or defaulted columns and no
constraint. During a rolling upgrade an older server sees a structured question
as free text and can record a free-text answer without `choice_ids`. The new
server reads that as an answer with no choice picked and accepts an exact
replay of it. A card an older server prepared on a structured question (free
text, no `choice_ids`) still confirms on a new server, as that free text.
