# Bind a WAG access token to one owner-approved action

This proposal specifies WAG-16. A workload proves its identity and base access through WAG. A signed-in human uses the owner decision inbox to approve one executable action. An action-specific access token can carry that decision to the executor once. [Relay WAG proposal](workload-authorization-grants.md) · [Owner decision inbox](human-decision-inbox.md)

## Current seams

Control’s approval request service records the requesting Relay agent ID, owner, workspace, action list and human decision. Its legacy redemption service verifies an attested recipient, live authority and conditions before atomically consuming one action. The existing MCP tools return an approval reference for that path. The WAG authority identifies a workload by issuer and subject. Two incarnations of a Relay agent can have the same Relay agent ID and different workload subjects. [Approval requests](../../src/delegation/approval-requests.ts) · [Redemption](../../src/delegation/service.ts) · [MCP tools](../../src/mcp/relay-messaging.ts) · [Workload authority](https://github.com/AgentWorkforce/relay-control/blob/9cff7439bf2dbfa49a7a192e423967605465284d/src/wag/authority.ts)

The published confirmation-card branches consume the card in the same transaction as the human decision. They recheck both deadlines after locking the live authority and cap a minted approval at the original request deadline. Use that decision transaction to create the WAG-bound approval. The WAG exchange and executor then reserve and consume the authorization for the exact operation. [Control confirmation engine](https://github.com/AgentWorkforce/relay-control/blob/4fda25308025aba03c0c5beeeccd69f9327542ed/src/human-inbox/engine.ts#L270) · [Cloud confirmation engine](https://github.com/AgentWorkforce/cloud/blob/0832e4d1bd607dab197cdcb97c202f1487a591bf/packages/web/lib/human-inbox/engine.ts#L270)

| Component | Responsibility |
| --- | --- |
| Owner decision inbox | Show the immutable action to the owner. Record the decision with the existing authenticated human flow. Keep the existing native confirmation cards and delegated approval routes on their current contracts. |
| Control authorization server | Authenticate the requesting workload, apply its live capability ceiling and reserve an approved action for one access token. Use a distinct redemption mode for requests opened as WAG. |
| Action executor | Own the operation schema, validate its actual request and atomically consume the reservation with the action or an outbox intent. For the first pilot, the executor and approval authority share Control’s database. |

## Record the action before the owner sees it

The WAG-authenticated `request_owner_approval` path derives issuer, subject, spawn, workspace and owner from the verified principal. It accepts exactly one action from an explicit executor registry, forces single use and scopes the request’s idempotency key to the exact workload. `get_owner_approval_request` resolves the same principal and returns that workload’s own request status. Neither call accepts an agent alias as identity.

The registry maps a capability to one HTTPS resource, operation ID, typed request schema, target resolver and human-readable rendering. Resolve a stable target ID in the requester’s workspace and capture its immutable revision or the executor’s compare-and-set version. Construct a versioned document from the validated operation, resource, target ID, revision and all inputs that affect execution. The executor normalizes defaults and rejects unknown or ambiguous fields before computing a SHA-256 digest over the document’s canonical JSON. Each version defines its allowed input types and normalization. Render the owner’s view from the same validated document and preserve the rendering with the request. A workload-supplied note can explain intent. Retain only the canonical identifiers, digest and fields required to show the decision and audit it. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)

Store the binding at request creation. A revised operation, changed input or replacement workload opens a new request. Include the stored operation digest and redemption mode in the versioned card digest so the human confirms this binding. The card decision transaction records a purpose-bound approval with the earlier of the original request deadline and the approval lifetime. The inbox uses the existing request ID and status. Once approved, its private status read also returns the redemption mode and canonical `authorization_details` for exchange. Legacy minting, attestation and redemption refuse WAG requests as sources of `approval_ref`. Keep the binding and approval decision in the same authority. The executor retains its existing policy and authority requirements, including separately authorized restricted operations.

## Exchange and reserve

The client submits the usual JWT bearer grant, exact `resource`, operation’s single required `scope` and one `authorization_details` form parameter. The parameter is a JSON array containing one object with these fields. [RFC 9396 §6](https://www.rfc-editor.org/rfc/rfc9396.html#section-6)

| Field | Value |
| --- | --- |
| `type` | `https://agentrelay.com/authorization-details/owner-action` |
| `locations` | One element, equal to the token request’s registered `resource` string. |
| `approval_request_id` | The opaque ID returned by the inbox tool. |
| `operation_digest` | Lowercase hexadecimal SHA-256 of the registered operation document. |

The token endpoint accepts this detail type only for configured executors. Unknown, duplicate or malformed details yield `invalid_authorization_details`. A mismatched binding, unknown request ID and unusable approval receive the same `invalid_authorization_details` response. Existing grant, resource and scope errors still apply to the respective base WAG checks. An authority outage produces a retryable service error.

In one transaction, recheck the live workload and its scope for the operation, lock the approval, compare issuer, subject, workspace, owner, resource and digest, and verify that the human decision is active. Consume the assertion ID, write the access record and reserve the action for that record’s internal token ID. Any failure rolls back all three writes. One approval may have one live reservation. Use the earliest of the grant’s expiry, the action token lifetime and the approved decision’s expiry. An expired unconsumed reservation can be replaced with a fresh assertion only after the same live checks. A consumed decision cannot be reserved again, including after a lost response.

Return the granted detail in the token response. Advertise the type in `authorization_details_types_supported` only where exchange and execution are both enabled. The generic WAG authorization path treats action-bound access tokens as inactive. The registered executor validates them through the action-specific path. [RFC 9396 §7](https://www.rfc-editor.org/rfc/rfc9396.html#section-7)

## Execute against the same live binding

For a Control-local operation, load the access record by bearer hash, reconstruct the digest from the actual typed request and check the stored token ID, audience and binding. Recheck current owner standing, workspace policy, workload and key state, approval, reservation, deadline, and operation preconditions under locks. Follow the existing workspace, membership, policy and approval lock order and establish a common position for the workload and target locks across writers. Preserve a fresh clock check after lock waits. The executor must compare against the target revision while holding its lock or in the same conditional mutation. A changed target requires a new approval.

Record the approval consumption, audit and local mutation or durable outbox intent in that transaction. Revocation, replacement, and policy or target changes that acquire the relevant locks first stop uncommitted work. If execution acquires the locks first and commits, a subsequent revocation stops future work. A retry after an ambiguous response can look up the same execution ID from a separately authorized status endpoint. A second execution request cannot create another mutation or intent.

An external executor needs its own explicit delivery contract. Its outbox consumer must send a stable execution ID through the destination’s idempotency mechanism and reconcile an ambiguous result. Where idempotency or result reconciliation is unavailable, an uncertain external execution remains spent and requires human review before a new action. The RelayCast and Cloud WAG resource tokens do not qualify those executors for action binding on their own.

## Pilot contract tests

| Boundary | Required evidence |
| --- | --- |
| Workload and inbox | Another owner, another workspace, a sibling and a replacement workload carrying the same Relay agent ID cannot read, reserve or execute the request. A WAG credential cannot decide it. An altered operation digest invalidates the card. A confirmation just before expiry preserves the original deadline. A confirmation after either deadline is refused. A legacy approval and a WAG approval cannot be redeemed through each other’s paths. |
| Exchange | Missing or denied decision, expired or invalidated approval, malformed or duplicate details, changed digest, wrong resource, scope uplift and a retired key are refused. Base exchange continues to work. A transaction failure leaves both the assertion and approval reusable within their original validity. |
| Reservation | Two fresh assertions competing for one approval yield at most one live token. Concurrent assertion replay yields at most one access record. At expiry, a fresh assertion can reserve an unconsumed decision only if it remains active and unmodified. |
| Executor | Changed arguments, target revision, operation, audience or token ID are refused and yield no mutation. Generic introspection refuses the action token. Two matching executions commit at most one action. A failed local mutation or audit rolls back consumption and intent together. A lost response leaves one queryable result. |
| Real PostgreSQL ordering | Exercise concurrent membership, policy, workload and approval revocations, reservation expiry while waiting, and a target change before execution. Prove each side of the commit ordering with separate connections. |

The first integration must name a supported Control-local operation and its owner, demonstrate the real database race cases and pin the accepted request schema before advertising this extension. WAG launch, base resource access, and existing card-based approvals can be reviewed independently.
