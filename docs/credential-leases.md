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
name), never a body field. That host name is declared by the member who signs
the Desktop in, so it narrows a rule but is no boundary between members: a rule
that names a machine must also name an agent id (agents are proven by their own
token). The lifetime is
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
   (`*` or an exact agent id) and machine (`*` or an exact name, only together
   with an agent id) all match. Rules only ever pre-approve targets the broker
   configuration marks `access: "read"`, and never when the workspace policy
   lists `credential_lease` in `require_tier_o`. Rules are a workspace admin's
   decision: per-owner ask-first lists and role bindings do not apply to them.
2. Anything else, including every `access: "write"` target, needs a **Tier O
   owner approval**: the broker opens an ordinary delegation approval request
   to the agent's owner for `{class: "credential_lease", target}` and answers
   `202 approval_required` with its `approve_url`. Once the owner approves, the
   agent asks again with `approval_ref`; the broker redeems the approval
   through the standard redeem (requester-bound, single use) and only then
   mints.
   - Only an approval of a request **this broker opened** counts. The broker
     records each request's agent, machine, target and the lifetime shown to
     the owner (`credential_lease_requests`); the lease is issued only to that
     agent on that machine for that target, for at most that lifetime. A
     delegate's (Tier D) approval, or an owner approval minted any other way,
     never issues a lease.
   - The agent's own delegation grant is a ceiling, as for every requester
     redeem: if the agent has a live or rule-backed grant that does not cover
     `credential_lease` (every preset and legacy rule leaves it out), the
     broker answers `403 out_of_scope` before asking the owner. Add the class to
     the agent's role or grant first.
   - Without an approvals page on the install (`SELFHOST_APPROVALS_PAGE`), no
     request is opened: `403 approvals_unavailable`. Rule-issued leases are
     unaffected.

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
`request_id` (`apq_…`) of a 202, or the approval id (`apv_…`) of such a
request. Send an `idempotency_key` (8–128 of `[A-Za-z0-9._:-]`) so a retry
returns the same approval request instead of opening another; a retry must
repeat the same `target`, `ttl_seconds` and `reason` from the same machine,
else `409 idempotency_conflict`. Use a new key for each new lease: a key whose
approval was already used answers `consumed`.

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
  `forbidden` 403 (not a Desktop-verified sign-in, or the caller's session or
  agent binding ended mid-request); `invalid_agent` 403; `not_enabled` 403
  (delegation off for the workspace) or 404 (broker not configured on this
  install); `machine_mismatch` 403; `unknown_scope` 404 (not configured, or
  not for this workspace); `approvals_unavailable` 403; `approval_denied`
  403; `approval_expired` 410; `not_found` 404 (no lease request of this agent
  matches `approval_ref`); `idempotency_conflict` 409; `revoked` or
  `tier_o_required` 403 (the rule was revoked, or the workspace began
  requiring owner approvals, while the lease was being issued); a redeem
  reason as 403 (`consumed`, `out_of_scope`, `revoked`, `expired`,
  `wrong_environment`, …) except `unavailable` and `condition_unavailable`,
  which are 503; `rate_limited` 429; `provider_unavailable` 502;
  `provider_unconfigured` and `unavailable` 503. An owner-inbox refusal
  passes its own code and status through.

### `POST …/messaging/credential-leases/list`

`{agent_id, agent_token, include_inactive?}` → `{data: {leases: [lease]}}`:
this agent's own leases, newest first, live ones only unless
`include_inactive`. Never a secret.

### `POST …/messaging/credential-leases/revoke`

`{agent_id, agent_token, lease_id}` → `{data: {lease}}`. Idempotent; another
agent's lease is 404. A revocable credential (Cloudflare, PostHog) is revoked
at the provider at once; if the provider is down the revocation sweep retries.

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
- Revocable credentials are queued in `credential_lease_revocations` when they
  are issued, due at expiry or at an explicit revoke. The queue has no foreign
  keys and stores the provider's non-secret id and locator (a Cloudflare
  account id, a PostHog host), so a credential is still revoked after its
  workspace is deleted or its target leaves the configuration. A failed revoke
  backs off per row (1 minute doubling to 6 hours) and never blocks the rest.
  One gap remains: if the process dies between minting and recording a lease,
  nothing is queued. A Cloudflare token still expires on its own; a PostHog key
  (labelled `relay-lease cls_…`) must then be deleted by hand.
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

A target may carry `organizations` and/or `workspaces` (id lists): only those
may lease it. On a multi-tenant install (`SELFHOST_TENANCY=multi`) a target
without either is leasable by nobody, so a provider identity is never shared
across organizations by default. A target that is not configured, or not for
this workspace, is `404 unknown_scope`. Each replica runs the revocation sweep
every minute.

## Caller seam

The broker depends only on a `LeaseCaller` (`src/credential-lease/service.ts`):
the workspace, the agent and its owner, the machine, a re-check of the caller's
credential, and the approval flow bound to that agent. Today the route builds
it from the Desktop bearer and the agent token (`kind: "desktop_agent"`). Once
WAG lands (relay-control#443) a `relay_wat_*` workload token builds the same
shape (`kind: "wag_workload"`), with the workload's machine binding as the
machine, without changing the broker.
