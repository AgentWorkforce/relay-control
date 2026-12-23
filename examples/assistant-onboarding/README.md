# Assistant onboarding example

A separate customer-facing UI for Dot and Grok Bot. It uses the owner HTTP
operations introduced in #517 and does not change the backend or assistant
pilot. Demo mode uses fictional browser-memory fixtures and makes no API calls.
The local server serves static files only; it does not implement owner sign-in.

The example uses Agent Relay's published dark palette, mark and wordmark,
message-tail shapes, and locally served Inter/Sora fonts. See
[`assets/README.md`](assets/README.md) for brand sources and font licensing.
No external font or asset requests are needed, and the server CSP is unchanged.

From the repository root:

```sh
npm ci
npm --prefix examples/assistant-onboarding start
```

Open `http://127.0.0.1:47933`. Choose **Try demo**. Scenarios include existing
accounts, existing links, new setup, an addressless Dot account, host-reported
unavailable accounts, missing choices, an outage and an expired owner session.
Exit or reload to reset the demo.
`ONBOARDING_PORT` changes the loopback-only port; `0` selects an available port
and prints it at startup (used by the browser CSP regression).

## What the flow does

- **Connect:** choose an exact host-provided binding, review the owner and
  assistant, and explicitly consent. Existing links remain visible even when
  the host returns no eligible choices. The UI never guesses which choice an
  existing link represents.
- **Verify link:** refresh the owner connection list. A link's presence is not
  a delivery check. This action sends no message, approves no reply and does
  not claim the provider is healthy.
- **Reconnect:** confirm disconnecting the selected link, then choose and
  consent to a new binding. The steps are intentionally separate: the contract
  has no atomic replacement operation. Pending requests are cancelled and do
  not resume. Reconnect is disabled when multiple links for the same provider
  remain active, or no eligible replacement exists; explicit Disconnect remains
  available for each link. After confirmation, a fresh list revalidates eligibility
  before deletion. Reading and deleting are separate HTTP operations, so this
  cannot guarantee atomic replacement across clients.
- **Disconnect:** confirm the exact link and its effects. Already approved
  replies remain shared; previously dispatched messages cannot be recalled.
  The provider account and Grok routine are not removed.
- **Set up:** offer guidance for reusing existing accounts and for new installs.
  No eligible choices does not prove that an account is new or uninstalled.
  Grok guidance distinguishes webhook and polling, eligible Cloud-copy/answer
  routines, sender filtering and trust, and configuration versus delivery.

The app uses plain text DOM rendering, an accessible native confirmation
dialog, keyboard focus restoration, loading locks and live status/error
announcements. Failed reads make cached links stale. Failed or uncertain
mutations require a fresh list before another mutation; connect is not
idempotent, so the UI never retries it automatically. An authentication refusal
clears the owner data. Closing the view suppresses late responses from that
session; it does not sign the user out of the host application.

## Host integration and missing backend requirements

Serve the five static assets on the same origin as the existing
`assistantApi` handler in `src/assistants/http.ts`. Use an independently
authenticated owner session bound to the application, environment, organization
and customer. The host injects its authenticated request function and trusted
application/environment labels through the module export:

```js
import { openOwnerSession } from "./onboarding.mjs";

const closeConnections = openOwnerSession({
  request: ownerAuthenticatedFetch,
  applicationName: authenticatedHost.applicationName,
  environmentName: authenticatedHost.environmentName,
});
```

The host supplies `ownerAuthenticatedFetch` and `authenticatedHost`; these are
not globals provided by this example. Load the HTML shell before calling the
export. The request function accepts `(sameOriginPath, fetchOptions)` and returns
a `Response`. It attaches the independently authenticated owner's authorization
to the existing handler; an application/partner key is never a substitute.
The UI supplies no bearer, sign-in form or pairing flow. It does not persist
credentials, and reopening after reload requires host injection again.
Call `closeConnections()` when the host signs out, changes the owner or unmounts
the view. A cleanup from an older session cannot close a replacement session.

The direct #517 handler expects a bearer. If the host uses browser cookies,
its own authenticated intermediary must map that session to the same owner
authorization and enforce its CSRF protections; this example adds no such route.
Never give this browser a partner credential, private inbox client, Grok routine
key, or workspace credential. Do not proxy an arbitrary user-supplied service
URL. The supplied static server has no proxy.

| Existing owner operation | UI use |
| --- | --- |
| `GET /v1/me` | `userId`, exact `choices`, active `connections`, and optional `unavailable`; request history is discarded |
| `POST /v1/me/connections` | Exact `{provider, bindingId, address}` selected from the host's choices |
| `DELETE /v1/me/connections/{id}` | Revoke the selected connection in the owner's scope |

The partner OpenAPI file deliberately excludes these owner operations. The
authoritative owner contract is `src/assistants/http.ts`; tests exercise that
handler with the real `AssistantRelay` and an isolated in-memory database.

The assistant-api integration branch adds `unavailable` records shaped as
`{provider, bindingId, error}` to the owner response. This UI retains and displays
them separately, never as selectable accounts. Unavailability overrides a
matching `(provider, bindingId)` even if it also appears in `choices`. Unknown
error strings receive generic unavailable guidance rather than being rendered
as provider instructions. A legacy response without the field means an empty
unavailable list; a malformed field is refused. The added response is covered
by fixtures; the real-handler test uses the #517 handler available at this base.

Per the assistant-api handoff, its `liveAssistants` host adapter provides
`bind(actor, RelayOwner, existingPrivateInboxParticipantId)`, `choices(actor)`,
`relay` and `handler(authenticate)`. The host mounts that handler only when opted
in, performs authenticated pairing, and maps verified sessions to owner access
including the trusted Relay owner. No owner identity or private inbox reference
is accepted from this UI; it submits only the existing choice payload and link
ID operations. The adapter remains owned by assistant-api and is not imported
from its sibling checkout or reimplemented here.

Production integration still needs these **host/backend capabilities**:

1. Hosted owner sign-in/pairing and trusted application/environment display
   metadata for the consent screen. The current response exposes only the
   customer ID. The host must inject labels matching the authenticated
   application/environment, never labels from user input or URL parameters.
2. Provider discovery/onboarding and validated setup handoffs. The new
   `unavailable` list identifies bindings that the host refused; an empty list
   cannot distinguish not-installed, unsupported, revoked or misconfigured.
   This UI does not invent OAuth URLs, setup links, grant IDs or bot addresses.
3. Linked-account metadata and per-connection readiness diagnostics. The
   connection list returns only `id` and `provider`; it cannot identify the
   selected account, report a reconnect reason or verify delivery. Grok's
   routine status is available through its documented MCP tool, not this HTTP
   contract. No readiness flags or health endpoint are fabricated here.
4. Dot support for addressless inboxes needs immutable-recipient send checking
   and a confirming receipt. These accounts remain unavailable in this UI.
5. Grok eligibility requires an active grant, answer-enabled Cloud-copy routine
   and sender filter that permits the host's private inbox identity. Polling
   requires actual polls; webhook acceptance does not prove execution. Setup
   prompts and URLs must come from the actual host tools.
6. A separate owner review surface for exact-text approval, plus retention and
   live-provider acceptance testing. This page shares no replies and gives no
   booking or other downstream action permission.

Do not use this example with real customer data or claim a live provider test.
See [assistant binding requirements](../../docs/assistant-client.md) and
[Grok setup and diagnostics](../../docs/grok-bot.md).

## Validation

```sh
npm --prefix examples/assistant-onboarding test
npm run typecheck
npm run test
npm run build
```

Browser tests use Playwright installed in your test environment:

```sh
npm --prefix examples/assistant-onboarding run test:browser
```

If Playwright or Chromium is provided outside normal package resolution, set
`ONBOARDING_PLAYWRIGHT_MODULE` to its `index.mjs` path and
`ONBOARDING_CHROMIUM` to the browser executable. Set `ONBOARDING_SCREENSHOTS`
to an artifact directory to capture desktop and mobile views. The browser
suite intercepts a fictional origin, serves local assets, and exercises both
demo and owner HTTP modes without contacting a real service.
