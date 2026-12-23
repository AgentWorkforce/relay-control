# Credential leases

A worker agent on a relay node often needs a provider credential for a few
minutes: a read-only GCP token to inspect production, a Cloudflare token to
ship one deploy. Static production keys on worker disks are what this replaces.
The credential lease broker mints a short-lived, scoped credential on request,
after a policy rule or the agent's owner approves it, and records every lease
in a ledger that never holds the secret.

Tracking: relay-control#676 (this broker), AgentWorkforce/cloud#7285 (the
hosted twin, same paths and shapes) and AgentWorkforce/relay#2536 (the
`relay auth lease` client in relay-node, which keeps leased tokens in memory
only). Sandbox proxy Phase 3 (`credential-proxy`, `sandbox-router`) is out of
scope.

## Lease targets

A lease names one target, `<provider>:<env>:<scope>`:

- exactly three segments, each `[a-z0-9][a-z0-9_-]{0,63}`;
- `provider` is one of `gcp`, `cloudflare`, `azure`, `posthog` (a new provider
  is a contract change in all three repositories);
- for example `gcp:prod:readonly`, `cloudflare:prod:deploy`.

Rule and grant patterns use the same shape with whole-segment `*`:
`gcp:prod:*`, `*:staging:readonly`. `gcp:prod-*:x` is refused.

The machine and the lifetime are not part of the target. The machine is the
one the caller's credential was issued to (today the Desktop sign-in's host
name), never a body field. The lifetime is
`min(ttl_seconds, rule max_ttl_seconds, the target's configured max_ttl_seconds)`,
60 s to 12 h, default 1 h.

## Delegation class

`credential_lease` is a delegation action class (target as above):

- It is **not** in `LEGACY_RULE_CLASSES`: a rule or grant made before it
  existed never covers it. No role preset includes it.
- Every approval of it is single use (`HIGH_RISK_CLASSES`): one owner
  approval mints exactly one lease.
- Its only condition is `not_before`.
- A role binding's `credential_lease` scope with repository targets covers no
  lease; an unrestricted one covers every lease target.
- A workspace whose delegation is off, or whose `allowed_classes` leaves the
  class out, issues no leases at all (`not_enabled`).

## Decision

1. A **policy rule** pre-approves a lease when its target pattern, agent
   (`*` or an exact agent id) and machine (`*` or an exact name) all match.
   Rules only ever pre-approve targets the broker configuration marks
   `access: "read"`.
2. Anything else, including every `access: "write"` target, needs a **Tier O
   owner approval**: the broker opens an ordinary delegation approval request
   to the agent's owner for `{class: "credential_lease", target}` and answers
   `202 approval_required` with its `approve_url`. Once the owner approves, the
   agent asks again with `approval_ref`; the broker redeems the approval
   through the standard redeem (requester-bound, single use) and only then
   mints.

## Agent routes

Caller: the owner's Desktop-verified bearer in `Authorization`, and
`{agent_id, agent_token}` in the body naming the caller's own agent, exactly as
the owner-question socket. Answers are `{data}` or `{error: {code, message}}`,
always `Cache-Control: no-store`.

### `POST /api/v1/workspaces/{id}/messaging/credential-leases`

```json
{"agent_id": "…", "agent_token": "…", "target": "gcp:prod:readonly",
 "ttl_seconds": 900, "machine_id": "build-01", "approval_ref": "apq_…",
 "reason": "inspect the failing job", "idempotency_key": "lease-7f3a…"}
```

Only `agent_id`, `agent_token` and `target` are required. `approval_ref` is the
`request_id` (`apq_…`) of a 202 or an approval id (`apv_…`). Send an
`idempotency_key` (8–128 of `[A-Za-z0-9._:-]`) so a retry returns the same
approval request instead of opening another.

- `200` issued:

  ```json
  {"data": {"status": "issued",
    "lease": {"lease_id": "cls_…", "target": "gcp:prod:readonly", "provider": "gcp", "env": "prod",
      "scope": "readonly", "agent_id": "…", "machine_id": "build-01", "ttl_seconds": 900,
      "issued_at": "…", "expires_at": "…", "decision": "policy", "policy_id": "clp_…",
      "approval_id": null, "revoked_at": null, "revoke_reason": null},
    "credential": {"kind": "oauth_access_token", "token": "…", "expires_at": "…",
      "env": {"GOOGLE_OAUTH_ACCESS_TOKEN": "…", "CLOUDSDK_AUTH_ACCESS_TOKEN": "…"}}}}
  ```

  `credential.env` names: GCP `GOOGLE_OAUTH_ACCESS_TOKEN` and
  `CLOUDSDK_AUTH_ACCESS_TOKEN`; Cloudflare `CLOUDFLARE_API_TOKEN`; Azure
  `AZURE_ACCESS_TOKEN`; PostHog `POSTHOG_PERSONAL_API_KEY`.
  `credential.expires_at` is when the provider stops honoring the credential;
  Azure fixes that at about an hour, so it can be later than the lease's
  `expires_at`.
- `202` `{"data": {"status": "approval_required", "target", "request_id", "approve_url", "expires_at"}}`.
  Ask again with `approval_ref: request_id`; while it is pending the answer is
  202 again.
- Errors (`code`, status): `invalid_request` 400; `unauthorized` 401;
  `forbidden` 403 (not a Desktop-verified sign-in); `invalid_agent` 403;
  `not_enabled` 403 (delegation off for the workspace) or 404 (broker not
  configured on this install); `machine_mismatch` 403; `unknown_scope` 404;
  `approval_denied` 403; `approval_expired` 410; `not_found` 404 (an
  approval request that is not this agent's); `idempotency_conflict` 409; any
  redeem reason as 403 (`consumed`, `out_of_scope`, `revoked`, `expired`,
  `wrong_environment`, …); `provider_unavailable` 502;
  `provider_unconfigured` and `unavailable` 503.

### `POST …/messaging/credential-leases/list`

`{agent_id, agent_token, include_inactive?}` → `{data: {leases: [lease]}}`:
this agent's own leases, newest first, live ones only unless
`include_inactive`. Never a secret.

### `POST …/messaging/credential-leases/revoke`

`{agent_id, agent_token, lease_id}` → `{data: {lease}}`. Idempotent; another
agent's lease is 404. A revocable credential (Cloudflare, PostHog) is revoked
at the provider at once; if the provider is down the expiry sweep retries.

## Owner and admin routes

Human-only (browser session or Desktop-verified bearer), Cloud's error body
`{error, code}`:

- `GET /api/v1/workspaces/{id}/delegates/credential-lease-policies` — live
  rules (any member).
- `POST …/delegates/credential-lease-policies`
  `{target_pattern, agent?, machine?, max_ttl_seconds?, note?}` → 201 the rule
  (owners and admins; at most 200 live rules).
- `DELETE …/delegates/credential-lease-policies/{clp_id}` — revoke a rule
  (owners and admins). A lease already in flight on that rule is refused.
- `GET …/delegates/credential-leases[?all=1][&include_inactive=1]` — a
  member's own agents' leases; `all=1` (owners and admins) every lease, with
  `owner_id` and the provider's non-secret `upstream_ref`.
- `POST …/delegates/credential-leases/{cls_id}/revoke` — a member revokes
  their own agents' leases, an admin any.

Audit events (the delegation audit log): `credential_lease.issued`,
`credential_lease.revoked`, `credential_lease_policy.created`,
`credential_lease_policy.revoked`. Owner approvals keep their usual
`approval_request.*` and `approval.redeemed` events.

## Secrets

- The leased credential is only ever in the one HTTP answer. It is never
  written to the database, the audit log, a log line or disk.
  `credential_leases.upstream_ref` holds the provider's own non-secret id (a
  token id, a key id, a service account email) for revocation and audit.
- Provider errors never carry an upstream body.
- The parent credentials the broker mints with are the control plane's own:
  - **GCP**: its workload identity (metadata server / Workload Identity)
    impersonating the configured service account with IAM Credentials
    `generateAccessToken`. Grant the control plane's identity
    `roles/iam.serviceAccountTokenCreator` on that service account. Lifetimes
    above one hour need the
    `constraints/iam.allowServiceAccountCredentialLifetimeExtension` org
    policy. Not revocable; it expires.
  - **Cloudflare**: `CREDENTIAL_LEASE_CLOUDFLARE_PARENT_TOKEN`, a token allowed
    to create API tokens; each lease is a new token with the configured
    policies and `expires_on`, deleted on revoke.
  - **Azure**: workload identity federation. The client assertion is a
    projected token file (`AZURE_FEDERATED_TOKEN_FILE` or
    `federated_token_file`) or this workload's GCP identity token
    (`assertion: "gcp_identity"`); never a client secret. Not revocable.
  - **PostHog**: `CREDENTIAL_LEASE_POSTHOG_PARENT_KEY`, a key allowed to
    manage personal API keys; each lease is a scoped key, deleted on revoke
    and by the expiry sweep (PostHog keys do not expire by themselves).
    Verify this against your PostHog plan before relying on it.

Setting any of these up in a real cloud account (service accounts, IAM
bindings, parent tokens) is an owner action and is not done by this change.

## Configuration

Off unless `CREDENTIAL_LEASE_CONFIG` (JSON) or `CREDENTIAL_LEASE_CONFIG_FILE`
is set; an invalid configuration stops startup, naming the field. It holds
references only:

```json
{"scopes": {
  "gcp:prod:readonly": {"access": "read", "max_ttl_seconds": 3600,
    "gcp": {"service_account": "lease-ro@acme-prod.iam.gserviceaccount.com",
            "oauth_scopes": ["https://www.googleapis.com/auth/cloud-platform.read-only"]}},
  "cloudflare:prod:deploy": {"access": "write", "max_ttl_seconds": 900,
    "cloudflare": {"account_id": "<32 hex>", "policies": [{"effect": "allow",
      "resources": {"com.cloudflare.api.account.<32 hex>": "*"},
      "permission_groups": [{"id": "<permission group id>"}]}]}},
  "azure:prod:reader": {"access": "read",
    "azure": {"tenant_id": "<uuid>", "client_id": "<uuid>", "scope": "https://management.azure.com/.default"}},
  "posthog:prod:readonly": {"access": "read",
    "posthog": {"host": "https://us.posthog.com", "scopes": ["query:read"], "scoped_teams": [2]}}
}}
```

A target that is not configured is `404 unknown_scope`. Each replica runs the
expiry sweep every minute.

## Caller seam

The broker depends only on a `LeaseCaller` (`src/credential-lease/service.ts`):
the workspace, the agent and its owner, the machine, a re-check of the caller's
credential, and the approval flow bound to that agent. Today the route builds
it from the Desktop bearer and the agent token (`kind: "desktop_agent"`). Once
WAG lands (relay-control#443) a `relay_wat_*` workload token builds the same
shape (`kind: "wag_workload"`), with the workload's machine binding as the
machine, without changing the broker.
