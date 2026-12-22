# Enterprise

This directory reserves the boundary for Enterprise features. No existing
features have moved. See the [draft Enterprise license](LICENSE) for
development, evaluation and production terms.

## Offline license design

The control plane owns membership. Its [advisory checker](../src/license.ts)
is compiled into the server build and remains outside this directory under
BUSL-1.1. No runtime hook or feature gate is enabled in this scaffold.
Before issuance, replace the compiled development public key with the
issuer's Ed25519 public key. Keep signing keys outside the product.

Pass a configured token, expected organization ID, canonical IDs of active
human members in production (`activeHumanIds`), and optionally canonical IDs of
active production agents (`activeAgentIds`). Exclude bots, pending invites,
service accounts and non-production users from `activeHumanIds`, and exclude
non-production agents from `activeAgentIds` before calling. Duplicate IDs
count once. The checker cannot reconcile separate offline deployments.
Organizations must account for affiliated deployments when applying the shared
grant (free internal production covers up to 5 active human seats and 10 active
agents; exceeding either limit requires a commercial license).

The token is two unpadded base64url segments separated by a dot. Sign the
ASCII bytes of the first segment with Ed25519. It encodes UTF-8 JSON with
`org` (organization ID), `expiry` (Unix seconds), `seats` (nonnegative integer),
optional `agents` (nonnegative integer) and `features` (string array). The
second segment encodes the signature.

No token produces no warnings. Report invalid tokens or excess seats/agents
only in an administrator banner or log, without recording the token. Expiry
starts a 30-day grace warning, followed by an expired warning. Exceeding either
`seats` or `agents` emits a single `over-cap` warning. Never disable features,
delete data or contact a licensing server.
