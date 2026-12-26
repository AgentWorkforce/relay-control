# Resolve an enrolled workload’s Control owner

`POST /internal/v1/workloads/owner-lookup` is a server-to-server read for an authorized Cloud workspace pair. A Cloud caller starts from the immutable RelayCast sender ID and workload issuer and subject on a recipient-authenticated delivery. RelayCast verifies the delivery. Control verifies the workload’s current owner and message-send eligibility. Cloud confirms the account link and applies its own inbox trust rules. [Owner mapping proposal](https://github.com/AgentWorkforce/relay-control/blob/2109ce6279684ab67a1b24480a47f958a893c1e3/docs/proposals/workload-owner-mapping.md)

## Control registration

An optional `owner_lookup` object on the existing WAG workspace configuration enables lookup for that pair. Its `registration_id` and positive integer `registration_revision` identify the pair. The `relaycast_workspace` is the immutable provider workspace ID. The exact `resource` must belong to the configured public RelayCast or RelayGate origin and grant `relay:message:send` under the workspace policy. Control derives the issuer and Control workspace from the WAG registration.

Use a dedicated opaque bearer with prefix `relay_wol_` followed by 32 random bytes encoded as unpadded base64url. `credential_sha256` holds the lowercase SHA-256 hex digest of that bearer. Each configured pair uses its own ID and bearer. Startup rejects reuse of a shared or scoped introspection credential for lookup. Removing the pair disables its lookup on reload. Updating the pair’s binding requires a new revision and corresponding configuration on the caller.

The configuration supplies a fixed registration for this server-side contract. The dual-admin registration and human account-link flows are separate implementation steps required for activation.

## Request and response

Send `application/json` with `registration_id`, `registration_revision`, `iss`, `sub`, `relaycast_workspace` and `relaycast_agent`. Send the dedicated credential in the `Authorization: Bearer` header. Use Control’s configured HTTPS origin. Derive the selection of the credential and origin from the active Cloud registration.

An active response is HTTP 200 and echoes the exact request tuple with `active: true`, `workspace` (the Control workspace ID), `owner_id` (the Control user ID), `checked_at`, and `expires_at`. Times are integer Unix seconds. The window starts before the live read and lasts at most 30 seconds. Cloud compares the echoed tuple with its registration and delivery, caps local validity at `expires_at`, and rechecks its live account link and membership when evaluating trust. Keep the response private to Cloud.

A mismatched binding, inactive workload, missing live owner membership or absent send scope returns HTTP 200 with `{"active":false}`. Caller authentication failure returns 401. Invalid JSON or fields return 400, a body over 4 KiB returns 413, and unsupported media returns 415. Rate limiting and authority outages return 429 and 503 respectively. An unconfigured endpoint returns 404. Cloud clears a positive cache entry after an inactive response. A service error does not extend an existing entry’s expiry. Account-link and workspace checks continue to govern authorizing use during the window.

The owner read has a 1.5-second deadline including pool checkout and a transaction-local one-second PostgreSQL statement timeout. A timeout returns 503. Control discards a checked-out connection on abort. A queued checkout can finish later, but the canceled request cannot run SQL.
