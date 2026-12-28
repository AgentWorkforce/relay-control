# MCP OAuth protocol slice

`src/mcp/oauth/protocol.ts` ports the pure OAuth contract from Cloud
`1776499a2cd9a514809f86fd874ebf269fd0a6db`, `packages/web/lib/auth/mcp-oauth.ts`.
Companion design: [PR #25](https://github.com/AgentWorkforce/relay-control/pull/25).

The factory requires a configured public origin. `enabledResources` defaults to
empty; callers must list only the resources their modules actually serve. The
issuer remains `<origin>/cloud`, root `/mcp` stays at the root, and the Sessions
and Events resources keep their `/cloud/api/v1/mcp/…` audiences. Discovery and
consent use the same enabled-resource set. Only omitted scope gets baseline
access; an explicit scope with no supported resource permission fails with
`invalid_scope`, including `openid` alone. This factory does not mount routes
or alter `src/mcp/catalog.ts` or its four default tool groups.

`mountedEndpoints` separately declares which authorization, token, registration,
revocation and JWKS handlers are actually mounted; the default is none.
Discovery advertises only those endpoints and their associated capabilities.
`oidcEnabled` defaults to false and requires mounted authorization, token and
JWKS handlers plus caller-configured signing support. A discovery-only caller
cannot advertise unmounted OAuth endpoints, OIDC signing or identity scopes.
Protected-resource metadata names this issuer only when authorization and
token handlers are mounted. Caller-supplied configuration arrays are copied.

This slice covers public-client registration validation, PKCE S256, exact
client/redirect binding, resource scopes, optional OIDC scope/sector/nonce,
Grok name hints and continuation eligibility, authorization `iss`, and MCP
JSON-RPC bearer discovery/step-up challenges. A valid hint is a consent default;
grants retain the canonical audience without the hint. Eligibility for
continuation does not prove grant ownership; the store must check it.

Adaptations from Cloud: origin and enablement are explicit rather than global
edition/environment state; invalid/disabled resources fail closed; redirect
validation rejects even empty fragments and literal control characters;
registration accepts only public-client authentication; validation also checks
the supplied client's ID; challenge values are printable ASCII, with the
`Agent Relay` realm. Challenge URLs accept relative `IncomingMessage.url` values
against the configured origin and handle malformed URLs without throwing.
`/cloud/mcp` is not the canonical `/mcp` resource; transport rewrites must supply
the public path. Empty state is echoed, and nonce is evaluated only for granted
OIDC. OAuth response fields replace any stale callback values while unrelated
callback query parameters are preserved. State is accepted up to 4096
URL-encoded characters and echoed exactly on successful and failed callbacks.
This permits opaque MCP-client state beyond the previous 1024-character limit
while bounding the encoded callback field, including Unicode expansion. A longer
state produces a local `invalid_request` instead of redirecting without state;
an uncorrelatable callback would hide this cause behind the client's
"missing state" error. A browser that is not signed in is sent to `/login`
with the whole authorization request as its `next` return target; that target
allows up to 8 KiB and keeps the same-origin, path-only and control-character
checks, so a maximum-length state survives sign-in instead of being dropped.
Provider (OIDC) sign-in keeps the encrypted attempt in up to five
2800-character cookie chunks with a digest-checked manifest, so the return
target also survives the provider round trip within browser cookie limits;
short attempts keep the single cookie.
Resource canonicalization uses the same parser as consent so URL normalization cannot
turn a rejected hint/resource into an accepted token audience.

The module issues no tokens and does not authorize a user or tenant. OAuth
stores, consent routes, bearer admission, OIDC signing, pinned participants,
History delegation and the Events pump remain later integration work. Store
and route work waits for #20 and the multi-tenant access helpers; History uses
the separately agreed read-only `mcp-grant` proxy contract. No deployment or
client cutover is enabled by this slice.


Claude Chat ACK repair reserves one row for30s without charging a retry. At most
four sends run in one pushed first-page catch-up, within the600ms total budget,
with500ms available before each send. Only an invoked send is charged, once,
using the exact reserved database timestamp and prior count. Twelve charged
attempts suspend automatic repair without removing the dispatch fence. A crash
can lose a charge after a real send; this undercount is not permission to inject
again. Late reservation completion never charges an unsent row.

Migration startup checks effective invalidation-trigger privileges for every
non-system authority-writer role after configured runtime grants, inside the
same transaction. Missing route or credential-clearing privileges abort before
COMMIT. Inherited and column-only grants are included; no role, grant or
SECURITY DEFINER function is added by this check. Cloud0553 enforces the same
check inside its migration transaction. Target role/lock admission and actual
stage/installed acceptance remain separate from these source checks.

ACK backlog age starts at the durable terminal settlement timestamp, rather than
the original claim. Repair counters describe outcomes observed within the request
budget; a receipt write that finishes after that budget is not added to that
request’s repair counters. The durable backlog snapshot remains authoritative.


Both invalidation functions remain SECURITY INVOKER. Their search path is pinned
to pg_catalog, public, pg_temp, and every data relation is identifier-qualified
from the triggering table's catalog namespace. This keeps production public and
isolated test schemas bound to their own relations. Migration and Control role
provisioning recheck the effective-writer privilege invariant; subsequent manual
ACL changes require the same check and target-specific operational review.

Successful certain-non-delivery deferrals emit the fixed aggregate `deferred`
counter. There is no automatic defer cap: reaching a retry count cannot justify
acknowledging, discarding or treating an undelivered message as uncertain. Each
live deferral rotates the attempt and retains the 30-second backoff. Readiness
resumes a pending finite catch-up; no standalone idle inbox polling is added.
A persistently increasing defer rate requires operator attention before rollout.

`status()` can durably change expired dispatching receipts to uncertain under
row locks, including on a claim read/miss. This is intentional fence maintenance,
not a permission to resend. For a legacy receipt lacking a saved upstream delivery
ID, inline ACK preparation can perform an inbox read before the separate 2-second
ACK network deadline. That lookup has the upstream client's own deadline; the
2-second value is not a bound on total settlement latency.
