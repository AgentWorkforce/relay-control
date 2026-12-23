# Control account proof for a workload owner link

Cloud starts a link from a signed-in browser, creates a 32-byte random challenge encoded as unpadded base64url, and keeps it bound to that browser session, user, workspace and the registration revision for at most five minutes. Control verifies the other signed-in account and issues a one-time proof. Cloud creates the durable link after verifying the proof and its own live session and workspace binding. [Owner-mapping design](https://github.com/AgentWorkforce/relay-control/blob/a17829f113e10f0d1baa4dd5565d64db9ae13a81/docs/proposals/workload-owner-mapping.md)

## Pair configuration

The WAG workspace registration’s `owner_lookup.owner_link` option enables these endpoints for that pair. Set `cloud_origin` to the exact registered HTTPS origin. Set `credential_sha256` to the lowercase SHA-256 digest of a dedicated `relay_wlc_` bearer with a 32-byte random base64url suffix. Use a bearer distinct from all owner lookup and introspection credentials. Changing either workspace binding requires a new registration revision and new challenges. The pair’s administrator confirmations and the Cloud initiating client are prerequisites for activation. [Owner lookup](workload-owner-lookup.md)

## Confirm the Control account

`GET /cloud/workload-owner-links/confirm?registration_id=…` shows the signed-in Control account, Control workspace and registered Cloud site. Cloud places the challenge in the URL fragment. The page removes the fragment and keeps the challenge in this tab while the person signs in. It shows a copyable confirmation after they choose to create one.

Control accepts a browser authentication timestamp at most five minutes old. Email and password sign-ins record the verified sign-in time. SSO records a verified provider `auth_time`, and the confirmation page's SSO sign-in requests fresh authentication. Browser sessions created by the configured Cloud bridge use the signed original Cloud sign-in time because the bridge verifies the same account. Workspace switches retain the timestamp and token refresh leaves it intact.

`POST /cloud/api/v1/workspaces/{workspaceId}/workload-owner-links/confirm` accepts a personal Control sign-in cookie and a same-origin JSON request. The browser asks the person to confirm linking their current Control account to the registered Cloud origin. It sends `registration_id`, `registration_revision` and `challenge`. The route derives the Control workspace and owner from the session and verifies current membership and the live workspace binding. HTTP 201 returns the pair binding and `code`, valid for at most 120 seconds. A duplicate challenge returns 409. The browser submits the code to the registered Cloud origin and keeps it out of URLs, logs and agent messages.

## Redeem the proof

`POST /internal/v1/workloads/owner-link/redeem` accepts the pair’s link bearer and a JSON body containing `registration_id`, `registration_revision`, `challenge` and `code`. Control verifies the exact registered binding and current owner membership, then atomically spends the unexpired code and audits the decision. HTTP 200 returns the pair binding, the echoed challenge, `owner_id` and an opaque `proof_id`. A stale, replayed, unknown or mismatched code returns `invalid_grant` with HTTP 400. Authentication failure returns HTTP 401. Both successful responses use `Cache-Control: no-store`.

The confirmation and redemption responses include `owner_label`, the Control account's email address. Cloud compares the returned label with the account the person confirmed. It also compares the returned `registration_id`, `registration_revision`, `iss`, `workspace`, `relaycast_workspace`, `cloud_origin` and `challenge` with its registration and initiating session before committing the link. Cloud owns the account link and applies its policy to replies and execution. If Control spent the code before the link was created, start again with a fresh challenge.

## Browser sign-in and recovery

Configure any fixed SSO callbacks on one HTTPS Control host registered for
this installation. Control redirects there before reading the challenge
fragment. Conflicting callback hosts or a callback outside the configured
Control sites disable this confirmation page. The challenge remains in
session storage in the original tab for at most five minutes. Sign-in opens
a separate tab. Return to the original tab and select **Check sign-in** if
it does not refresh automatically. The same-origin notification contains
only a completion signal. The original tab checks the signed-in account
again and still requires a confirmation click.

For Google Workspace, enable the ID token `auth_time` claim for the OAuth
client. Control requests it alongside `max_age=0`. Missing or future
authentication times and old sessions cannot produce a proof. Token
issuance and refresh times cannot substitute for authentication time.
The Cloud sign-in bridge passes through the verified authentication time.
A delegated, provisioned or desktop session cannot satisfy this check.
