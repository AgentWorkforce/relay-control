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

## Shipping composition and protected bootstrap template

The server calls `composeOpAuthority`. An unset or false `OP_AUTHORITY_ENABLED` keeps both routes unavailable. Explicit opt-in requires all the settings below. Invalid configuration prevents startup. This is a source template for a later operator-reviewed bootstrap.

| Setting | Source |
| --- | --- |
| OP_ENGINE_ORIGIN | Exact Engine HTTPS origin |
| OP_ENGINE_WORKSPACE | Exact Engine-issued workspace ID, 1–255 visible ASCII characters; numeric IDs are supported |
| OP_BROKER_ACTOR | Immutable numeric broker actor in that workspace |
| OP_ENGINE_OBSERVER_TOKEN | Dedicated Engine observer credential with the required OP and DM visibility |
| OP_ENGINE_RESOLVER_TOKEN, OP_GATE_RESOLVER_TOKEN | Separate resolver service credentials, one per authenticated caller |
| OP_BROKER_VERIFIER_TOKEN | Dedicated verifier service credential |
| SELFHOST_PUBLIC_URL | Exact Control HTTPS origin and service audience |

**Operator record template.** Use an owner-controlled transaction and bound parameters. The application runtime can only select the two OP tables. No data is seeded by the migration. Obtain the logical runtime, family and key approval from an independent operator enrollment. Never construct them from the incoming resolver request.

1. For first enrollment, insert `op_runtime_enrollments(family_id,owner_id,org_id,workspace_id,relay_workspace_id,agent_id,claim_id,logical_runtime_id,runtime_key,translator_id,predecessor_epoch,valid_until)` and retain the returned enrollment_ref and revision. Leave epoch null, and leave predecessor null for the first family generation. A null translator explicitly approves direct mode. Canonical reads must find the same current workspace mapping, membership and consumed, unreleased agent claim.
2. After Engine verifies possession and issues an incarnation, reconcile its authenticated public record (workspace, actor, enrollment reference and key) through the protected operator procedure. Bind its ID once with `UPDATE op_runtime_enrollments SET epoch=:verified_epoch WHERE enrollment_ref=:approved_ref AND revision=:approved_revision AND epoch IS NULL AND revoked_at IS NULL`. Require exactly one affected row. The resolver never takes an incoming epoch as new authority. Same-key renewal keeps the epoch.
3. Insert `op_runtime_profile_grants(enrollment_ref,delegation_id,profile,environment,max_minutes,valid_until)` for the explicit dev/test delegation. The parent must be an active direct person-issued delegate grant for the same owner, organization, workspace and agent. An existing generic grant alone grants no OP access. New profile authority or changed scope requires a new row.
4. Revoke by setting revoked_at on the enrollment or grant. Replacement uses one transaction to revoke the old enrollment and insert the new revision, with a fresh key and the retired predecessor epoch. Grants do not carry forward. An issued incarnation can be attached only once. Expired, revoked, mismatched or missing records cannot produce a positive decision.

Each verification reads enrollment, grant, parent delegation, claim, membership and workspace mapping in a **single fresh primary SQL statement** after the independent message read. Engine observation times must fall within the previous 60 seconds at that statement, and the local observation must follow acceptance. The result is an as-of lease clipped to the earlier Engine, database, grant and application deadlines. Revocation after that snapshot is visible on the next verification; there is no cross-service serialization.

Example parameterized provisioning statements for review (placeholders only). The operator must verify the intended Control person, family, key fingerprint, translator, actor and expiry before binding the parameters. A zero-row result is a refusal. Do not retry it with a different principal.

```sql
INSERT INTO op_runtime_enrollments
  (family_id, owner_id, org_id, workspace_id, relay_workspace_id, agent_id,
   claim_id, logical_runtime_id, runtime_key, translator_id, predecessor_epoch, valid_until)
SELECT :family_id, a.user_id, w.organization_id, w.id, w.relaycast_workspace_id,
       a.agent_id, a.claim_id, :logical_runtime_id, :approved_public_key,
       :approved_translator_or_null, :retired_predecessor_or_null, :enrollment_deadline
FROM workspaces w
JOIN delegation_agent_bindings a ON a.workspace_id=w.id AND a.relaycast_workspace_id=w.relaycast_workspace_id
JOIN delegation_claims c ON c.id=a.claim_id AND c.workspace_id=w.id AND c.user_id=a.user_id AND c.agent_id=a.agent_id
JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=a.user_id
WHERE w.id=:application_workspace AND w.relaycast_workspace_id=:engine_workspace
  AND a.user_id=:owner AND a.agent_id=:engine_actor AND a.claim_id=:consumed_claim
  AND c.consumed_at IS NOT NULL AND c.released_at IS NULL
RETURNING enrollment_ref, revision;

INSERT INTO op_runtime_profile_grants
  (enrollment_ref, delegation_id, profile, environment, max_minutes, valid_until)
SELECT e.enrollment_ref, d.id, :approved_profile, :dev_or_test, :max_minutes,
       least(:grant_deadline, d.expires_at, e.valid_until)
FROM op_runtime_enrollments e
JOIN delegation_grants d ON d.workspace_id=e.workspace_id AND d.organization_id=e.org_id
  AND d.owner_user_id=e.owner_id AND d.delegate_agent_id=e.agent_id
WHERE e.enrollment_ref=:approved_ref AND e.revision=:approved_revision
  AND e.epoch=:verified_epoch AND e.revoked_at IS NULL AND d.id=:direct_delegation
  AND d.status='active' AND d.revoked_at IS NULL AND d.trust_rule_id IS NULL
  AND coalesce(d.kind,'delegate')='delegate' AND d.created_auth_method IN ('session','desktop_bearer')
RETURNING grant_id;
```
