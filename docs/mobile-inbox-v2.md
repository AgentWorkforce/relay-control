# Product delivery for Owner Inbox alerts

This path is opt-in per workspace and owner. Legacy senders keep v1. The
inbox stays authoritative when push is unavailable. This migration does
not change chat delivery.

## Provisioning contract

An authorized operator separately configures the product-owned
[push gateway](https://github.com/AgentWorkforce/cloud/tree/feat/relaycast-boundaries/services/mobile-push).
Use an approved HTTPS origin, independent random grants and the existing
credential-encryption mechanism for this service. Keep Apple signing keys
at the gateway. Self-hosted installations must explicitly opt into sending
device and session identifiers to an external gateway. A private gateway
with approved signing keys is also possible.

Use the existing human_inbox_alert_producers row. The encrypted plaintext
must be a JSON object with exactly these fields.

| Field | Value |
| --- | --- |
| version | 2 |
| workspace_id, owner_user_id, scope_id, gateway_origin | Exact database binding. A new scope starts with mobile_v2_ and never belongs to v1. |
| credential | Dedicated mpa_live_ enqueue bearer |
| register | Independent mpd_live_ registration bearer |
| verify | Independent mpv_live_ eligibility bearer |

Each bearer has 43–128 URL-safe characters after the prefix. Product and
gateway grants must agree on principal, expiry and scope. The product never
sends the user's access token to the gateway. The gateway receives only a
session reference for a device, and an opaque request ID, retry key and
deadline for an alert. Never log bodies or authorization headers.

## Pilot and rollback

1. Deploy recording exclusions in both routers before any device traffic.
   Require device-session proof, explicit workspace consent and notification
   permission. Control accepts a verified ios_native session with cli:auth.
   A legacy inbox-only session cannot register. Cloud currently checks a
   verified desktop session bound to that workspace. Direct iOS sign-in on
   Cloud still needs a native consent and verifier flow. Leave that cohort
   disabled. Never present a phone as a desktop to obtain permission.
2. Test PUT and DELETE on /cloud/api/v1/workspaces/{workspaceId}/mobile/push-device
   with each supported bundle and matching environment. The client persists
   an installation UUID and advances a positive generation for every change,
   including deletion. PUT must include consent equal to owner_inbox_push_v1.
   A 409 means a stale or ambiguous installation. Do not force takeover.
3. Before changing a producer, pause new dispatches for the cohort, drain
   all previously leased mobile rows and expire or fence the old receiver's
   attempts. A single producer row cannot service two delivery scopes.
   Change the sealed record only once drained. Re-register the device and
   verify eligibility with a non-sensitive test request. Keep legacy chat
   registrations active. Never send one inbox request through both paths.
4. Before each APNs attempt the gateway sends a POST to the same product
   route using only its verification bearer. Require a matching live session,
   membership, scoped outbox entry, frozen expiry and a pending request.
   Test cancellation, sign-out, replacement, expiry, revocation, replay and
   lost acknowledgments. A 202 only acknowledges durable queue acceptance.
5. Roll back with the same drain procedure, revoke the old grant, restore
   the original sealed v1 record and confirm registration. Keep schemas and
   old client reads intact until the compatibility window closes.

No credential, deployment or live database operations are performed by this change.
