# OP enrollment and credential intake (source only)

Control owns both internal POST routes. The default application has no OP authority and returns 503. The source adapter is supplied only by the trusted application composition root. This change provisions no operator records or service credentials.

| Route | Dedicated caller | Request | Positive response |
| --- | --- | --- | --- |
| /internal/v1/op-runtime-enrollments/resolve | Engine or Gate, op-runtime-enrollment:resolve | v3 purpose, operation, enrollment reference, Relay workspace, numeric actor, Ed25519 public key and expected incarnation | v3 active enrollment, revision, approved translator or explicit direct mode, observation time and deadline |
| /internal/v1/credential-intake/verify | OP broker, credential-intake:verify | messageId only | messageId, agentId, workspaceId, ownerId, hostId, registrationEpoch, taskId, acceptedTextSha256 and validUntil |

The dedicated bearer belongs to a single configured service, purpose and HTTPS audience. The HTTP edge must terminate TLS for that configured origin and preserve its Host. Registering a person, agent or workspace credential as a service credential is unsupported. The enrollment lookup requires an operator-approved immutable person, application workspace, Relay workspace, actor, registration family and logical runtime mapping. A key or enrollment reference supplied by a caller cannot create a record. An explicitly null translator is an approved direct-mode enrollment. The operator mapping provider must reject unresolved family/key or ownership changes; a replacement enrollment cannot inherit an earlier accepted event.

The Engine evidence client reads the protected observation and the ordinary original-message endpoint independently, with a workspace and broker actor pin, no redirects and a five-second per-call timeout. On every broker verification, Control compares the immutable accepted digest to the current digest and to SHA-256 of the independently read exact UTF-8 text before extracting profile scope. The returned digest comes from the accepted observation. The broker must separately hash its own message read as specified by layered-agents PR 107 at 57cb83f.

The canonical provider must read the active enrollment and delegated grant together, qualify the observation order for that decision, and include validity limits inherited from every dependency. Absent, ambiguous, expired or revoked authority must never yield an active snapshot. Control compares the qualified grant's person, both workspace identifiers, actor, epoch, enrollment revision, logical runtime and dev/test profile. The provider may shorten validity or refuse if its ordering guarantees are insufficient.

The decision expires at the earliest authority deadline or observation freshness limit, at most 60 seconds. It describes independently sampled authority. Engine's SQL commit cannot serialize later Control revocation. The broker repeats verification before its final decision. Status 403 represents a refusal; status 503 represents a missing or unavailable authority. Errors contain no upstream text or credentials.
