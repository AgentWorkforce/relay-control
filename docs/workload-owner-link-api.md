# Control account proof for a workload owner link

Cloud starts a link from a signed-in browser, creates a 32-byte random challenge encoded as unpadded base64url, and keeps it bound to that browser session, user, workspace and the registration revision for at most five minutes. Control verifies the other signed-in account and issues a one-time proof. Cloud creates the durable link after verifying the proof and its own live session and workspace binding. [Owner-mapping design](https://github.com/AgentWorkforce/relay-control/blob/a17829f113e10f0d1baa4dd5565d64db9ae13a81/docs/proposals/workload-owner-mapping.md)

## Pair configuration

The WAG workspace registration’s `owner_lookup.owner_link` option enables these endpoints for that pair. Set `cloud_origin` to the exact registered HTTPS origin. Set `credential_sha256` to the lowercase SHA-256 digest of a dedicated `relay_wlc_` bearer with a 32-byte random base64url suffix. Use a bearer distinct from all owner lookup and introspection credentials. Changing either workspace binding requires a new registration revision and new challenges. The pair’s administrator confirmations and the Cloud initiating client are prerequisites for activation. [Owner lookup](workload-owner-lookup.md)

## Confirm the Control account

`POST /cloud/api/v1/workspaces/{workspaceId}/workload-owner-links/confirm` accepts a signed-in Control account cookie and a same-origin JSON request. The browser asks the person to confirm linking their current Control account to the registered Cloud origin. It sends `registration_id`, `registration_revision` and `challenge`. The route derives the Control workspace and owner from the session and verifies current membership and the live workspace binding. HTTP 201 returns the pair binding and `code`, valid for at most 120 seconds. A duplicate challenge returns 409. The browser submits the code to the registered Cloud origin and keeps it out of URLs, logs and agent messages.

## Redeem the proof

`POST /internal/v1/workloads/owner-link/redeem` accepts the pair’s link bearer and a JSON body containing `registration_id`, `registration_revision`, `challenge` and `code`. Control verifies the exact registered binding and current owner membership, then atomically spends the unexpired code and audits the decision. HTTP 200 returns the pair binding, the echoed challenge, `owner_id` and an opaque `proof_id`. A stale, replayed, unknown or mismatched code returns `invalid_grant` with HTTP 400. Authentication failure returns HTTP 401. Both successful responses use `Cache-Control: no-store`.

Cloud must compare the returned `registration_id`, `registration_revision`, `iss`, `workspace`, `relaycast_workspace`, `cloud_origin` and `challenge` against its registration and the initiating session before committing the link. Cloud owns the account link and applies its own policy to replies and execution. If Control spent the code and Cloud did not create the link, start again with a fresh challenge.
