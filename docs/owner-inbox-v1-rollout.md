# Owner inbox v1 implementation and rollout

The design remains [the human decision inbox proposal](proposals/human-decision-inbox.md), including the closed design PR #440. This implementation adds human confirmation endpoints and read-only MCP review; it does not enable trusted chat callbacks, focus routing or a mobile swipe interface.

## API compatibility

`GET /api/v1/workspaces/{workspaceId}/delegates/inbox?inbox_version=1` returns the combined question/approval shape, digest, configured-origin detail link and `owner_confirmation_v1` capability. Unversioned Desktop list/answer/decision routes keep their existing contract during client migration. Only a browser session with CSRF protection or a verified Desktop bearer may prepare or confirm a decision. MCP review tools return a safe link requiring that human flow; they never receive its capability.

A confirmation lasts at most five minutes and never outlives the request. Its random secret is returned only to the human client, stored as a hash, bound to that client session, and consumed with the decision, audit and alert settlement in one transaction. A stale or expired card can leave the request pending: clients refresh the item after 409. A consumed or settled request cannot be decided twice. Cancellation is limited to the exact originating identity.

New approval requests are single use, default to 60 minutes and cap at 1,440 minutes. Version 1 questions opt into those same lifetimes. Legacy questions without `inbox_version` retain the 1–10,080 minute range and omitted expiry means no expiry. Existing stored deadlines are never shortened. Roll out the additive schema first, update clients to opt into v1, then separately announce any retirement of legacy creation. Review consent never permits reading the owner's free-text answers. There is no answer-sharing consent implementation in this version.

Creation resolves idempotency before charging the pending quota. Questions cap at 20 pending per originating agent and 200 per owner/workspace under an owner quota lock. Creation is also bounded to 40 requests per agent and 400 per owner/workspace per minute; confirmation preparation is bounded to ten per request per minute. Creation-rate retries wait one minute; the pending cap requires settlement, expiry or cancellation.

## One shared contract and CI

`contracts/owner-inbox/v1/suite.mjs` is the canonical executable contract. Both services' `source.json` pins the same full Control commit and SHA-256; Cloud's checked-in copy is a verified test artifact, not another contract authority. Service-specific fixtures use their own migrations, production stores, authorization adapters and in-memory databases. Runtime code never imports a sibling service's source or database.

The reusable `owner-inbox-parity.yml` workflow checks the pin and byte equality, then runs both adapters, including HTTP boundary tests, before the existing Control verification and Cloud PR gate can succeed. Its artifact records both resolved full head SHAs and the suite checksum. Candidate branches are retained during the paired rollout; changing the counterpart ref requires rerunning both adapters and recording the new pair. After both implementations land, update those refs to the supported main/trunk lines through reviewed changes.

Control is public and Cloud is private. Control's parity job requests contents-read access to Cloud through the existing GitHub App credentials. If that installation lacks access, the gate fails; do not broaden installation permissions, add credentials, skip the peer adapter, or change branch protection as a workaround. Cloud promotion CI also depends on parity. These workflow dependencies do not edit the protect-main ruleset.

The additive Control schema manifest was captured from a fresh in-memory migration database for the new objects only. The PostgreSQL 15 CI harness must validate its catalogue definitions before signoff. Cloud includes the SQL, journal entry and full generated Drizzle snapshot together. Applying either migration to a real database is outside this build authorization.

## Notification delivery dependency

Urgent/blocking creation atomically writes unique Desktop and mobile outbox rows. The worker leases bounded batches, uses stable provider idempotency keys, retries ambiguous outcomes, fences late attempts and settles alerts when an item is decided, cancelled or expired. Its transport input contains only owner/workspace/request routing IDs, destination and fixed generic text. It carries no question, actions, answer, agent name, approval reference, URL or confirmation secret, and defines no lock-screen decision action.

The transport adapter is an explicit integration dependency. Ordinary Relaycast DM/APNs presentation is not proof of generic decision push. Until app/notification maintainers provide and verify a compatible sink, retain pending outbox rows and keep the feature drafts held. The worker tests prove durable retry and payload boundaries, not delivery on a physical Desktop or iOS device. Question detail links currently use the working human-authenticated detail API, because the existing dashboard renders approvals only. Native clients use that same endpoint to render questions. A browser question card is a separate client integration, and must be proven before replacing this detail link with a dashboard URL.

## Release evidence

Keep the implementation PRs draft with `merge-train:hold` until both services' CI passes, notification integration is proven, and an independent reviewer signs off on each exact head. Send the full heads and CI results for owner approval. No merge, deployment, real-database migration or protect-main change is authorized by this implementation plan or by a passing test.
