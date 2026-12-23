# Response-policy grant closure v1 (proposed, unmounted)

Control owns the mutation. Cloud consumes the authenticated Control response. This source proposal defines no deployed route, database migration, credential or live integration.

## Request and caller binding

POST /api/v1/response-policy/grants/{grantRef}/closure with application/json. grantRef is an opaque, non-secret Control reference. Request body is exactly {"generation":"opaque-generation","operationId":"unique-opaque-retry-id"}. Both are required nonempty strings. Reject unknown fields, including caller-supplied tenant, owner or principal IDs. Preserve the same operationId and complete request on retry.

Require authenticated service-to-service transport and a currently authorized caller bound by Control to the intended closure audience, capability, workspace, typed subject and grant. A Cloud service identity alone cannot select a person's or agent's grant. Resolve the authenticated delegated subject from trusted context: self-person requires the exact immutable person; owned-agent requires the exact immutable agent and a current independently verified ownership relation. Keep subject kinds distinct even if identifiers coincide. Missing or ambiguous identity, workspace, home, ownership or permission fails closed. Cloud #6906's local mapping cannot confer closure authority. The authentication mechanism and mapping authority require owner agreement before enabling the route.

## Results

All replies use application/json and Cache-Control: no-store. A successful commit returns 200 {"status":"closed","operationId":"…","generation":"…"}. This means Control durably closed the named generation. It makes no claim about already-committed receipts or external delivery. Error bodies contain only {"error":"code"}:

- 400 invalid_request for malformed input.
- 401 unauthenticated for missing or invalid caller authentication.
- 403 refused for missing permission, unavailable subject binding due to absent mapping, or unknown/foreign grant. Use an indistinguishable refusal for out-of-scope references.
- 409 stale_generation for an authorized grant with a different current generation; 409 operation_conflict for reuse of a scoped operationId with different input.
- 503 authority_unavailable when current authority or durable outcome cannot be established. Timeout, transport failure, malformed response or 5xx leaves the caller's outcome unknown.

## Atomicity and replay

Serialize closure with receipt commit, retirement and generation replacement under the same grant fence. Persist closure and its scoped operation result together before ACK. If a receipt wins first it remains historical; if closure wins first no later receipt may commit for that generation. Repeated closure of an already closed current generation succeeds idempotently for a currently authorized caller. An identical operation retry returns the durable result only after current caller/subject/scope authorization; a replaced generation returns stale_generation. Keep retry identity scoped to caller, tenant and typed subject; bind it to grant, generation and complete request. No retry can close a replacement generation. After a lost ACK retry the identical operation; never infer closure from a missing receipt or substitute a fresh generation automatically.

## Acceptance gates

Review wire compatibility with Cloud before adopting this proposal. Require authenticated self-person and owned-agent positive cases, swapped kinds and lost ownership refusal, cross-tenant indistinguishable refusal, same-key/different-request conflict, duplicate/lost-ACK recovery, and both PostgreSQL lock orders on independent connections. Storage implementation, physical expiry semantics and the HTTP release boundary remain unverified. Production stays unmounted.

## Unmounted PostgreSQL source checkpoint

`src/response-policy/grant-transaction.ts` implements the closure/receipt ordering slice. Both operations lock the same grant row and read a current, purpose-specific service/person/typed-subject delegation under a shared row lock. The caller supplies the actor only after authentication; the adapter never parses an actor from HTTP. Self-person must equal the authenticated person. Owned-agent requires the exact current owner/agent binding. The binding authority must retire the stored relation synchronously on ownership or delegation loss and use the same grant-first lock order. An asynchronously refreshed Cloud snapshot cannot populate this authority. Credential authentication, mapping population/retirement and actual HTTP release remain integration dependencies.

The disposable schema is in `test/fixtures/response-policy-pg/schema.sql`. No production migration installs it. Independent PostgreSQL connections exercise closure-first (zero receipts/outbox) and receipt-first (one historical receipt/outbox); both preserve one durable closure and refuse a retry after authorization loss. This slice accepts an already verified publication key and digest. Native epoch/claim retirement, enrollment, proof verification, physical commit-time expiry, scoped replay and production lifecycle fencing beyond this grant remain outside its evidence.
