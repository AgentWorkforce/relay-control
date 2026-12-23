# Human decision inbox for Agent Relay

Agent Relay should collect questions and approval requests from a person's agents in one private **Needs your input** inbox. The person can answer in Relay Desktop or ask Skip to summarize what needs attention. A decision returns to the originating session, so the person can manage many agents without opening each chat.

Status: backend questions, severity, idempotent approval creation, and the combined pending list shipped in relay-control #417/#422 and cloud #6959/#6968/#6983. This proposal extends that implementation with owner decisions from any verified client. Desktop, mobile, and chat-card behavior below is a delivery contract, not a claim that those clients already implement it. Nothing here authorizes a merge or deployment.

## Requests and severity

| Category | Agent entry point | Human action |
| --- | --- | --- |
| Question | `ask_owner_question` | Answer a question or select an option |
| Approval | `request_owner_approval` | Approve or deny the exact requested actions in the existing approval flow |

Both tools belong in the default Relay MCP surface. Questions carry the text, a severity, and a stable idempotency key. Approval requests carry exact actions and accept optional severity and idempotency metadata for compatibility. The server resolves the workspace, owning human, originating agent, and return route from authenticated identity. It returns a durable receipt with the request ID and status. A retry with the same key and content returns the same receipt. A changed request uses a new key.

- **Blocking** means dependent work is stopped. Put the request first in the inbox and send an immediate, deduplicated Desktop notification.
- **Urgent** means a decision is time-sensitive while other work can continue. Surface urgent requests promptly. A question can include an expiry regardless of severity.
- **Normal** means the decision can wait for the next inbox review. Show it in the count and digest.

Show questions and approvals in one list with client-side category filters. Within a severity, surface the oldest requests first. The API supplies the requester, age, and request content. The runtime integration can add a verified session link and structured information about what is waiting. Collapsing a notification leaves the request pending. If notification delivery fails, the persisted item remains visible in the inbox and the notification worker can retry.

## Control API

Control exposes `GET /api/v1/workspaces/{workspaceId}/delegates/inbox` to a signed-in browser or verified Desktop human. It returns pending items in severity order, with a bounded `limit` and a `truncated` flag. The human answers with `POST /api/v1/workspaces/{workspaceId}/delegates/inbox/questions/{requestId}` and an `answer` string. Approval decisions use the existing `delegates/approval-requests/{requestId}` route.

The requesting agent can read its own answer with `get_owner_question` or check its approval with `get_owner_approval_request`. Existing approval callers can omit the new `severity` and `idempotency_key` fields. Those requests appear at normal priority.

Callers can set `expires_in_minutes` (1–10,080) when opening a question. The receipt includes `expires_at` from the database clock. An unanswered question expires at that time, leaves the pending inbox, and reports `expired` to the requester. A late answer returns HTTP 409 with code `expired`. Retrying the same submission keeps its original deadline. Adding, removing or changing the lifetime with the same key returns `idempotency_conflict`. Use a new key to ask again after expiry. Questions without a lifetime remain open until answered.

## Relay Desktop and Skip

Add a **Needs your input** row with a pending count to the redesigned workspace sidebar. Home can show the highest-severity requests and link to the full queue. Each row opens the question or approval in place, with a separate link to the original session for context.

Skip or another agent that the owner authorizes can answer “What is blocking my agents?” through a read-only `list_owner_requests` tool. The signed-in owner enables review for a specific shared-sessions OAuth connection with `PUT /api/v1/workspaces/{workspaceId}/delegates/inbox/reviewers/{grantId}` and `{"enabled": true}`. The read permission is workspace-bound and rechecked against the live grant on every call. The short `/mcp` URL serves the same shared-sessions tools with its own OAuth grant and supports the same explicit opt-in. The agent can open a specific item for review. An approval decision continues through the authenticated human action and existing policy checks. An approval ID is issued only when the existing approval engine records a successful decision.

## Enforce the waiting state in managed runtimes

Managed runtimes must persist the request before entering a human-wait state. The runtime links that state to the returned request ID and resumes the originating session only after it receives the authorized decision for that request. Independent work can continue. When the inbox is unavailable, surface a delivery failure and retry the same operation using its idempotency key.

Adapt native question and permission events in managed Claude and Codex sessions to the same inbox. A native response must be bound to the exact pending tool request. The current repository and runtime approval gates still determine which actions may proceed.

Managed harness instructions direct agents to use the inbox for clarifications and decisions. The host enforces structured waits and native requests. External clients that only provide an MCP connection receive the tools and the instruction. Plain chat output can still bypass them on those clients, so label that connection’s enforcement coverage accurately. Ship enforcement per harness after proving that structured waits, native prompts, answers, and denials all round-trip.

## Delivery boundaries

- Control authenticates the requester and owner, stores or resolves the private request, and exposes owner-scoped list and decision operations. Approvals reference the existing Tier O request or the exact native permission event.
- Relay runtime adapters identify the native request, publish the inbox item, and route the decision back by its request ID.
- Relay Desktop and Skip read the same owner-scoped queue. Skip receives only the fields needed to summarize and direct the person to the appropriate action.

Test with multiple agents and owners. Verify that an agent can open its own request, a second user cannot list or resolve it, and a blocking request produces one alert even after retry. Verify that an answered question resumes only the original session, and that a denied, expired, or stale approval leaves the gated action stopped. Exercise desktop restart, a temporarily disconnected agent, and a failed notification independently of request storage.

## Owner decisions from any verified client

Owner decision, 2026-12-08: an in-chat approval is a **server-issued confirmation bound to a request ID and action digest**, short-lived and single use, confirmed only by the owner's own verified client. Agent-written chat text never counts. Delegates, agents, OAuth inbox reviewers, and the requester cannot decide, even if they share the owner's account, can read an item, or know its confirmation ID. This extends the inbox above; it does not create another queue or approval engine.

### Client baseline and compatibility

The relay-app lead reported the following baseline on 2026-12-08, against main `f20eea70` and the unlanded `review/codex-owner-inbox-beta-rebased` head `56d188c`:

| Client | Shipped behavior | Built but not landed |
| --- | --- | --- |
| Desktop | Native question escalation sends question DMs, answered with `answer <ref> <n|text>`, with a 30-minute native timeout. There is no owner approval decision UI. Existing alerts concern marked DMs and opt-in coordination. | A **Needs your input** queue in macOS and GTK, with category filters, severity/age order, answer, approve/deny, and original-session navigation. It polls the existing combined list every 30 seconds with bounded backoff and uses a Desktop sign-in bearer. |
| iOS/iPad | `QuestionCard.swift` / `QuestionCardView.swift` parse question DMs into options/free-text cards and reply by DM. No approval card or decision-inbox API client. Question DMs receive ordinary Relaycast APNs message push; a local-message fallback is used without an APNs token. | No iOS decision-inbox counterpart in the Desktop stack. |
| Desktop decision notifications | No landed decision-specific notifier. | A journal deduplicates blocking/urgent notifications. Fixed generic lock-screen text and an `agent-relay-owner-inbox:<id>` link open the item. Notifications require a recently active display-capable app. |

Native question DMs are a separate legacy runtime channel; their short `q...` references and 30-minute timeout are not durable `huq_` inbox receipts. Migrating that channel needs an explicit runtime adapter and round-trip proof. Ordinary message APNs delivery does not demonstrate decision-specific routing, deduplication, or owner confirmation.

Preserve the current `huq_`/`apq_` IDs, combined-list envelope, and existing list/answer/approval routes. The unlanded Desktop implementation posts `{"answer": ...}` to `/delegates/inbox/questions/{huq_}` and `{"decision": "approve"|"deny"}` to `/delegates/approval-requests/{apq_}`. It treats 404/409 as settled and removes the item; 401/403 clears the queue until sign-in. Do not change that contract underneath its deployment validation. Publish a versioned `owner_confirmation_v1` capability and migrate clients explicitly before enabling confirmation-required behavior on existing routes. The new endpoints below are additive; a new human MCP transport must not call a legacy route as a bypass.

For confirmation-aware clients, distinguish a terminal item from an expired or stale card: a 409 can leave the request pending. Refresh the owner-scoped item and show a fresh confirmation when appropriate rather than unconditionally removing it. Keep the old route's existing 404/409 settlement contract during the compatibility period. Existing browser/verified Desktop decisions retain the current explicit human-click behavior until their confirmation-aware replacement is enabled; they never become available to agent or reviewer credentials.

The app lead's reported release holds are deployed-backend route validation, a signed-in two-account click-through, release review, and Khaliq's own beta approval. Lock-screen wording and urgent batching remain product decisions in that stack; the notification contract below is proposed behavior, not a claim those decisions have been settled.

### Identity and client boundary

Reuse cloud #6704's `humanCaller` rule: a current workspace member using a signed-in browser session with origin/JSON CSRF checks, or a live Desktop-verified sign-in bearer. Control uses its equivalent `humanPrincipal` verification. The authenticated user must equal the item's `owner_user_id`; an organization admin has no override. Ordinary CLI tokens, MCP OAuth tokens, workspace keys, agent tokens, role bindings, approver grants, and a claimed owner name do not establish this identity. Recheck membership and credential revocation when confirming, under the same authorization locks as the decision.

An OAuth-connected Grok Bot can request a card through the read-only review path; it cannot confirm the card. The trusted chat UI must call the human confirmation API through its own verified owner session. A provider webhook saying "the user clicked", an MCP argument claiming a client type, or a callback signed only by the bot does not meet this rule. Until that provider has a verified human-client integration, its card opens the existing signed-in approval page. Mobile likewise uses a proven human sign-in path; do not classify every mobile bearer as a Desktop-verified bearer to make it work.

Desktop's agent session socket must not expose the human confirmation endpoint or forward its credentials. Human UI traffic and agent MCP/socket traffic remain separate. A button rendered inside agent text or a webview supplied by an agent has no authority.

### One item shape and tool surface

List and get return one discriminated item shape: `kind`, `request_id`, `status`, `severity`, `requester`, `created_at`, `expires_at`, and `approve_url`; an approval adds canonical `actions`, `action_digest`, `single_use`, and terminal decision time; a question adds `question` and optional choices. Only the verified human owner sees `answer` in owner list/get projections. Inbox-review consent does not authorize answer sharing: OAuth, bot and delegate reviewers never receive answer text, even after settlement. A separate, explicitly scoped sharing consent would be required before adding such a feature. The originating requester keeps its existing dedicated answer poller contract. `approve_url` is also a safe human detail link for a question. During the additive API rollout it points to the human-authenticated question detail endpoint; use a dashboard question card only after that client implements and verifies it. Compute it from the configured service origin and encoded server IDs. It contains no credential or confirmation capability. It must never come from the requester, a note, a Host header, or an OAuth redirect URI. List responses keep the existing bounded limit and `truncated` behavior and sort by severity, creation time, then ID.

| MCP tool | Access and behavior |
| --- | --- |
| `list_owner_requests` | A verified human client, or a live OAuth grant with explicit inbox-review consent, lists pending items with `approve_url`. Reviewer reads stay read-only. |
| `get_owner_request` | The same owner-scoped human/reviewer access reads one question or approval, including its terminal state. A reviewer cannot obtain confirmation capabilities or free-text answers; terminal state and timestamps are sufficient for review. |
| `approve_owner_request` / `deny_owner_request` | Prepare a server-issued card for this exact request and decision. Commit only when invoked by a verified human-client transport carrying the bound human confirmation. An ordinary MCP invocation returns `confirmation_required` and the safe `approve_url`; it never decides. |
| `answer_owner_question` | Prepare/confirm a human answer through the same human-client boundary. Bind the answer digest and selected option, if any. An agent's proposed answer cannot become a human answer. |
| `cancel_owner_request` | The authenticated originating agent cancels only its own still-pending item. It cannot approve, deny, answer, revoke an issued approval, or cancel another agent's item. |

Keep `get_owner_question` and `get_owner_approval_request` as requester-only polling tools. Introduce owner/reviewer reads explicitly rather than broadening those pollers to every identity owned by the same person. Both public MCP entry points use the same registration and authorization rules. Tool discovery and a `readOnlyHint` are not authorization.

Use these HTTP seams in both services; each service owns its database and implementation:

| Route under `/api/v1/workspaces/{workspaceId}/delegates` | Contract |
| --- | --- |
| `GET /inbox?inbox_version=1` | Combined pending list with safe detail URLs and action digests. Unversioned list retains its existing client contract. |
| `GET /inbox/requests/{requestId}` | Human owner reads a single item; an authorized reviewer uses the separately authenticated MCP review adapter. |
| `POST /inbox/requests/{requestId}/confirmations` | Human-only preparation of a card for `approve`, `deny`, or `answer`; no state change to the item. |
| `POST /inbox/requests/{requestId}/confirmations/{confirmationId}` | Human-only confirmation and atomic transition; never accept actions or owner identity from this body. |
| `POST /inbox/requests/{requestId}/cancel` | Requester-authenticated cancellation, with server-resolved origin identity. |

The existing human approval and question-answer routes must use the same confirmation service when clients migrate. Do not leave an alternate unconfirmed mutation path available to a new human-client MCP transport. Existing signed-in browser buttons remain usable during rollout: the browser prepares a card and confirms after a fresh explicit click. Reading a page, following a link, asking for a list, and opening a push never decide anything.

### Card and atomic decision protocol

1. Resolve the item by workspace, owner, and request ID. Return 404 for another owner's item, another workspace's item, or a missing item. Establish owner/reviewer scope before lazy expiry, so an unauthorized read cannot mutate the item or produce item-specific audit data.
2. The server produces versioned canonical JSON from stored, validated actions, including class, exact target, conditions, and any security-relevant execution pin. Sort action and condition sets deterministically; reject duplicate or ambiguous keys. Hash the canonical bytes with SHA-256 and return `action_digest`. For a question, hash the stored question/version and the exact proposed answer bytes; option answers must name a stored option. Do not hash an agent's prose interpretation of the action.
3. Human-only preparation stores a random confirmation ID, owner/workspace/request binding, digest, proposed decision, authenticated client/session binding, creation time, expiry, and consumed time. Store a hash of any random confirmation capability, never the raw capability in logs or the inbox. A confirmation lasts five minutes or until the item's expiry, whichever is earlier. Several open clients may prepare cards; a successful decision invalidates every remaining confirmation for the item.
4. Render the confirmation from server-derived structured fields: requester identity, action class, full target, execution pins/conditions, severity, expiry, digest, and a clear approve/deny control. Show agent notes and question text as untrusted quoted content, outside the server-generated action label. Escape markup, bidi controls, and embedded links; do not turn an agent-supplied URL or button label into an approval control. For free-text answers, the human reviews the exact answer before confirming.
5. On the explicit human click, re-prove the same owner and verified client/session. In one transaction, lock the request and confirmation, sample the database clock after obtaining the locks, verify pending state, expiry, decision/digest/client binding, current membership, credential/grant revocation as applicable, and current delegation policy. A body-supplied digest must match the stored digest and recomputed stored action. Credential evidence is server-validated, never an arbitrary `client_id` header.
6. Mark the confirmation consumed and transition the item once, append audit, mint the existing Tier O approval when approving, and insert the delivery/outbox event in that transaction. Denying mints nothing. Approval receipt, card confirmation, and downstream redemption are separate single-use checks; possession of a request ID, digest, or approval ID alone grants nothing. A cancelled, denied, expired, or stale request never resumes the gated action.

An already answered/approved/denied/cancelled item or consumed confirmation returns HTTP 409 `already_decided`, including for an identical second decision. An expired item or confirmation returns 409 `expired`. A mismatched action or stale head returns 409 `stale_action` and requires a fresh request/card. Failed authentication does not consume a valid card. A failed transaction consumes nothing. If the commit succeeds but the response is lost, the client reads the item to learn its result; it must not retry execution on a spent approval. Successful confirmation does not bypass CI, CODEOWNERS, policy, or downstream redeem gates.

### Lifetimes, caps, cancellation, and compatibility

New approval requests default to 60 minutes and accept 1–1,440 minutes. Question creation deliberately versions this change: `inbox_version: 1` opts into the same default and cap; existing callers without that field retain 1–10,080 minutes and omitted expiry means no expiry. The rollout first adds storage and both creation paths, then updates clients to opt into v1, and only a separately announced API-version retirement may remove legacy creation. No migration rewrites existing deadlines, including no-expiry questions; retries keep their original version and duration. This is an intentional migration from the seven-day question route, rather than a reinterpretation of its current contract. The expiry is persisted from the database clock, preserved across idempotent retries, displayed on every client, and checked after taking the decision lock. An approval minted from the request is single use and expires no later than the request's original deadline; deciding at minute 59 must not create a fresh hour of authority. A new approval request cannot opt out of single use. Existing manually minted Tier O approvals remain governed by their own API contract.

Existing questions allowed a seven-day lifetime or no expiry; existing approval requests defaulted `single_use` to false. Roll out the new contract explicitly: normalize new inbox requests to single use, reject `single_use: false` with a field-level error, and document the change in both MCP schemas and clients. Preserve legacy request IDs and poller status compatibility. Do not silently shorten a previously promised deadline. Legacy pending questions with no deadline stay visible and cancellable; legacy approvals requiring reusable authority must be replaced with a fresh single-use request before in-chat approval. List/get label that replacement requirement and retain the existing browser handling until migration is complete.

Cap new pending questions at 20 per originating agent and 200 per owner per workspace. Count only unanswered, uncancelled, unexpired questions under a serialized owner quota lock. Resolve an existing idempotency key before charging quota, so a retry at the cap still returns its receipt. At the cap, return 429 `pending_question_limit` and a bounded retry hint; never discard an older request or convert a question into an approval. Add bounded creation rate limits for both kinds and confirmation preparation to prevent notification/card abuse.

Cancellation is a terminal `cancelled` state. Check the authenticated agent against the stored origin and owning workspace, lock the item, cancel only if still pending, invalidate confirmations, and audit. A race with a human decision has exactly one winner; the loser gets 409. Notify the originating session by its persisted route. Additive migrations store cancellation and confirmation metadata; use an expand rollout across old/new processes so old pollers do not misread a new terminal state as approval.

### Audit and delivery

Write durable events for `requested`, `listed`, `read`, `approved`, `denied`, `answered`, `expired`, `cancelled`, confirmation issuance/consumption/refusal, and notification delivery/refusal. Preserve existing `approval_request.*` and `human_inbox.*` namespaces. Every event records server-resolved workspace and owner, item kind/ID, actor kind and authenticated identity, registered client identity, auth method, timestamp, and decision/digest where applicable. Reviewer list/get events include the live OAuth grant reference and `reviewer` actor kind; they must not look like a human read. Requested events cover questions as well as approvals. List audit stores count/filter/truncation, not every question or answer. Never audit credentials, confirmation capabilities, arbitrary notes, or free-text answers. Do not rely on client telemetry for this record.

Persist expiry and its audit once, using a background sweeper plus authorized lazy reads/decisions. Expired items leave the pending list even if the sweeper is delayed. Storage failures must not fabricate a terminal status. Creation and every successful terminal transition enqueue delivery atomically with persistence. Deliver only a durable decision identifier and have the runtime re-read its authenticated request; never treat notification text as authority.

Blocking and urgent creation send an immediate Desktop notification and mobile push, deduplicated by `(workspace, owner, request_id, created, destination)`. An idempotent create, worker retry, reconnect, or list refresh cannot produce a second alert for that destination. Use a durable outbox/unique key, provider idempotency when supported, and stable platform notification identifiers; do not promise exactly-once delivery from APNs or a crashed worker. A delivery failure leaves the inbox pending and retryable. Normal items appear in the count/digest. Terminal events remove or update stale alerts without creating another urgent alert.

Push payloads contain opaque routing IDs and generic wording, not actions, questions, answers, approval IDs, or capabilities. A push opens the trusted client, which reauthenticates and fetches the server card. No approve/deny quick action on the lock screen. Desktop shows the same **Needs your input** list/count and full server card; mobile shows that queue and opens the same request. A second device's stale card shows the terminal result after a 409. Disabled notification permission or an offline device cannot hide an item from the queue.

### Relayed approvals and GitHub action gaps

Relaying a card or receipt never changes the item's originating agent, human owner, audience, or workspace. Owner/reviewer get solves the current inability to inspect another originating identity's item without weakening requester polling. The requester's own poll still returns the issued approval reference after an authorized human decision. A receiving agent must use the existing attestation/redeem path, checking the verified sender, recipient, exact target, current head, and single use. A forwarded human quote, `owner_bot` provenance alone, or another agent's "approved" message grants nothing. If the current redemption audience cannot represent a required handoff, return an actionable refusal and file a fresh request bound to the intended executor; do not broaden the audience silently.

`pr_ops` currently accepts `owner/repo#N:rerun_ci`, so a push-triggered Actions run without a PR is unrepresentable. Keep that validator intact. Add a versioned workflow-run operation contract naming repository, exact provider run ID, attempt, workflow identity, immutable head SHA, and requested operation (`rerun_all` or `rerun_failed`). Its policy class and CODEOWNERS standing need an explicit protocol decision before shipping; do not smuggle a run ID into a PR target or reuse a broad `release`/`external_comms` target. Update request schemas, server card rendering, attestation, redeem checks, executor, both services, and runtime compatibility together, with a closed capability/version gate. Until then, report `unsupported_action` and keep the action blocked.

`merge` currently requires `owner/repo#N`; rejecting `owner/repo@main` is correct because a branch does not identify the PR or the reviewed head. For a PR merge, resolve one concrete PR against the intended base, display the base branch, and require its exact `head_sha` plus the normal CI/review conditions. Never select the first matching PR or reinterpret branch integration as a PR merge. A direct branch-to-branch merge needs a distinct versioned operation naming source SHA, destination ref and expected destination SHA, current CODEOWNERS standing on the protected base, and atomic compare-and-swap execution. Keep it unsupported until all validators and redemption/execution consumers support that contract.

### Threat model and required acceptance evidence

| Threat | Enforcement and acceptance evidence |
| --- | --- |
| Replay or two devices deciding together | Request and confirmation locks, expiry checked after locking, single-use mint/redeem; concurrent approve/deny/cancel produces one terminal result and audit/outbox event, all losers 409. |
| Delegate/requester self-approval | Every human mutation uses live `humanCaller`-equivalent proof. Test agent, workspace, plain CLI, OAuth reviewer, revoked Desktop bearer, another human, and same-owner requester credentials against preparation and confirmation. |
| Prompt injection or altered card | Render only server-derived action labels, isolate/escape untrusted content, bind digest/answer/decision. Test hostile notes, bidi targets, altered actions/options, fabricated buttons, and changed heads. |
| Relayed-approval confusion | Read authorization does not confer decision or redeem rights. Test forwarding to a different executor and cross-owner/cross-workspace receipt reuse; poll only on the authentic originating identity. |
| Cross-workspace or owner access | Scope every lookup before mutation; return indistinguishable 404 for authenticated nonowners. Test list/get/card/confirm/cancel and revoked reviewer grants, with no victim-specific audit side effects. |
| Phishing links or click tracking | Configured-origin URLs, no bearer values in URLs, no agent-supplied link as a decision control; GET and push open are side-effect-free. Test hostile Host/origin/note URLs, CSRF, open redirects, and copied confirmation IDs on another client. |
| Queue or notification abuse | Transactional pending caps, rate limits, idempotency before quota, durable dedup. Test simultaneous creates at cap, retry after terminal/expiry, crash/restart, provider timeout, and offline devices. |

Prove an end-to-end request → combined list/get → server card → verified human confirmation → one persisted decision → origin poll → exact-action redemption. Repeat for question answer, deny, expire, cancel, policy narrowing, credential revocation, concurrent clients, and response loss after commit. Verify audit on creation and reviewer list/get. Client acceptance must include Grok's browser fallback and, separately, a real verified in-chat card; Desktop restart; mobile foreground/background push; and dedup after delivery retries. A mock provider or successful compile is not evidence that the verified chat-client integration or APNs delivery works.

### Ownership and rollout gates

Backend maintainers own this specification and Cloud/Control parity. App maintainers own Desktop, iOS and push integration; release status is verified separately from backend source review. The Grok trusted-human card adapter requires a named client owner before enabling in-chat decisions; until then the signed-in-browser fallback is the supported path.

Open the spec PR first, then separate Cloud and relay-control code PRs, all with `merge-train:hold`. Require independent review pinned to each exact head and fresh review after material head changes. Keep client integrations disabled until backend authorization, migrations, conformance tests, and each client round trip pass. Khaliq's own approval through a `request_owner_approval` link is required before any of these PRs merges or anything deploys. A peer's summary of that approval cannot substitute for the actual request and existing approval/redeem gates.
