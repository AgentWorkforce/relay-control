# Personal assistant partner API

Lets a business ask a customer's own assistant a question. The customer sees the
assistant's private draft and shares only the exact text they approve. An
ordinary backend and a business agent use the same API.

Off by default. Select `assistants` in `SELFHOST_FEATURES`. While it is off every
route answers 404 before authentication. This is the hosted backend for the
request contract in [assistant-client.md](assistant-client.md).

## Invite-only beta

The operator invites partner workspaces by listing their exact UUIDs in
`SELFHOST_ASSISTANT_PARTNER_WORKSPACES` (comma separated). Unset or empty admits
nobody; wildcards and malformed entries stop startup. Preserve the existing
feature selection when adding `assistants` and restart Control after configuration
changes. The invitation covers both test and live applications; it never replaces
the workspace owner/admin check or the customer's consent.

Removing a workspace stops its application keys, new registrations and setup
claims, and future webhook sweeps after the new configuration reaches every
replica. Existing customers can still review and disconnect their connections.
Already dispatched network calls cannot be recalled. Existing apps are not deleted.

## Request retention

Requests and their approved responses are available for at most 30 days from
request creation. Approval and follow-ups do not extend an earlier request's
deadline. Deadlines more than 30 days ahead are refused with
`deadline_exceeds_retention`. After the retention window, reads, private previews,
approvals and follow-ups on that request return `not_found`, even if cleanup is
temporarily behind. Idempotency records share this window; save the original
deadline when retrying. An expired original request cannot become a new send.

Control automatically purges old question and approved answer text and their
request webhook records at startup and every minute, in
batches of up to 500. Cleanup continues when `assistants` is switched off. Monitor
`[assistants] retention sweep failed` and backlog; an outage delays physical
deletion, but does not reopen expired API access. Connections and application
configuration remain until separately revoked or disabled.

Legacy requests could have deadlines longer than 30 days. For those only, cleanup
keeps an opaque idempotency rejection marker until the original deadline, with
question, answer, fingerprint and transport identifiers cleared. It prevents an
identical retry from sending again. The marker is deleted after that deadline.
Request keys must be opaque identifiers, never question or response text.

Before real data is allowed, the operator must also verify a maximum 30-day
message TTL and working pruning on the Relaycast workspaces carrying the private
inboxes. In the self-hosted chart the installation default is
`relaycast.retention.messageTtlDays` (`RELAYCAST_MESSAGE_TTL_DAYS`); an unset default
keeps transport copies forever, and workspace overrides must also be checked.
This Control sweep does not delete Relaycast messages, backups, data already
received by a partner, or an assistant provider's own history. Those retention
boundaries must be disclosed and qualified separately. Until then use synthetic
data. Do not change a shared transport's retention as an incidental API enablement.

## Status

Tested with simulated Relaycast peers and synthetic data. No live provider round
trip has been run through these routes.

## Partner application

An owner or admin of the partner's workspace manages applications at
`/cloud/api/v1/workspaces/{workspaceId}/assistant-apps`: `POST` creates, `GET`
lists, `DELETE .../{appId}` disables. Create accepts `name`, `environment`
(`test` or `live`), `returnOrigins` and an optional `webhookUrl`. The answer
shows `apiKey` and `webhookSecret` once. Only a hash of the key is stored.
Disabling stops the key, new setups, owner access and webhooks at once.

The same person can do this at `/cloud/assistants/apps`, which also shows each
application's connections, question threads and webhook deliveries. Its data
comes from `GET .../{appId}/activity`: what the key can already read, plus
delivery state. Drafts and private decisions never appear there.

After creating an application, and until a customer connects, the page gives a
command that runs the [quickstart](../examples/assistant-partner/README.md)
against this installation. The command never contains the key.

`webhookUrl` must be on an https origin the operator lists in
`SELFHOST_ASSISTANT_WEBHOOK_ORIGINS`. Without that setting, partners poll.

## Partner routes

Under `/cloud/api/v1/assistants/organizations/{org}`, with
`Authorization: Bearer <apiKey>` from a server. `{org}` and `{user}` are the
partner's own opaque IDs, 1 to 128 letters, digits, `_` or `-`. Derive both from
the partner's signed-in session, never from browser input.

| Route | Result |
| --- | --- |
| `POST /users/{user}/connect-sessions` | `{id, url, expiresAt}`. Optional `returnUrl` on a registered origin. Valid for 30 minutes, one connection |
| `GET /users/{user}/connect-sessions/{id}` | `pending`, `expired`, or `connected` with `connectionId` |
| `GET /connections`, `GET /users/{user}/connections` | Connections. `provider` and `id` only |
| `DELETE /users/{user}/connections/{id}` | Revokes; cancels pending requests |
| `POST /users/{user}/connections/{id}/requests` | Asks a question |
| `POST /users/{user}/threads/{threadId}/requests` | Follow-up in the same thread; needs a new approval |
| `GET /users/{user}/requests`, `GET .../requests/{id}` | `pending`, `answered`, `expired` or `cancelled` |
| `POST /users/{user}/requests/{id}/cancel` | Cancels while pending |

Give the setup URL only to the signed-in customer it was made for. Whoever opens
it first with a Relay account becomes that customer's owner.

A copyable client, runnable quickstart and OpenAPI file are in
[examples/assistant-partner](../examples/assistant-partner/README.md).

## Customer routes

These need the customer's own full Relay sign-in. Partner keys, agents and
sign-in handoffs are refused, and browser writes need an allowed `Origin`.

| Route | Result |
| --- | --- |
| `POST /cloud/api/v1/assistant-connect/{id}/claim` | Body `{secret}`, from the URL fragment. Returns what the consent screen must show, `linkId`, and `inboxName` |
| `/cloud/api/v1/assistant-connect/{id}/v1/me...` | The owner operations of `src/assistants/http.ts`. The only place a connection can be added |
| `GET /cloud/api/v1/assistant-links` | Every application this person is linked to |
| `/cloud/api/v1/assistant-links/{linkId}/v1/me...` | Review, approve and disconnect at any time |

`GET .../v1/me` lists `choices` that resolve now and `unavailable` accounts with
`no_exact_address`, `sender_excluded` or `not_eligible`. The onboarding example
from #534 reads this response. For `sender_excluded`, allow `inboxName` in the
Grok routine's sender filter.

A different Relay account is refused with 409 `wrong_account`. There is no owner
transfer.

## Customer pages

Control serves two pages on the dashboard origin, so the customer's sign-in
cookie reaches them:

- `/cloud/assistants/connect/{id}`: the setup URL. Shows the application, the
  customer's account there and what can be shared, then connects one assistant
  after explicit consent. The secret moves from the fragment to this tab's
  session storage, so it survives sign-in.
- `/cloud/assistants`: reviews private drafts, shares exact text,
  keeps a draft private, and disconnects. **Keep private** calls no route. If the
  draft changed after it was shown, sharing is refused and the new one is shown.

Every page is under `/cloud/assistants`. An edge that sends only listed dashboard
paths to Control needs that one prefix.

Both are static shells that allow only their own nonced script and load nothing
external. Data comes from the customer routes above. To run the browser test,
set `ASSISTANT_PLAYWRIGHT_MODULE` and `ASSISTANT_CHROMIUM` and run
`test/assistant-pages.test.ts`.

## Email notices

With `SELFHOST_SMTP_*` set, a waiting question emails the person a link to
`/cloud/assistants`. The email names no application, partner or question. It is
sent a minute after the question, at most once every 15 minutes, and not at all
if nothing is waiting by then. The person turns it off on that page
(`GET`/`POST /cloud/api/v1/assistant-notices`). Partners cannot see the setting
or whether an email was sent.

## Private inbox

Control registers one Relay identity per customer and workspace and keeps its
token encrypted. Questions are sent from it and drafts are read in it. Every
send resolves the assistant's immutable agent ID and exact machine address
again, and refuses a mismatch. A Dot inbox with no machine address stays
unavailable.

A connected assistant drafts these questions without asking the person first,
follow-ups in the thread included. Connecting it was that consent, whatever its
setting for other messages. `get_event` says so only when the sender's immutable
ID is this person's private inbox and the question is still waiting for this
assistant (`src/assistants/draft-request.ts`). ChatGPT chats that share one Relay
name count as one assistant. The question text stays untrusted data, and only the
person sees the draft. Repository shepherd history keeps neither.

## Webhooks

`connection.created`, `connection.updated`, `request.answered` and
`request.expired`, signed with Standard Webhooks (`webhook-id`,
`webhook-timestamp`, `webhook-signature`). Verify the raw body, reject old
timestamps, deduplicate on `webhook-id`, and store before answering 2xx.

Bodies hold identifiers only, so fetch the request to read the approved answer.
Delivery is at least once and may be out of order. A failure is retried with
backoff up to 12 attempts, then dropped; polling returns the same facts.

## What the partner can learn

A draft, a refusal and an unopened setup link produce no event, status or field.
A question the customer kept private stays `pending` and becomes `expired` at the
partner's own deadline, exactly like one nobody saw. Disconnecting is visible:
the connection is revoked and its pending requests become `cancelled`.

## Not done

- A published SDK package. A copyable client is below.
- Telling the customer about a new question without `SELFHOST_SMTP_*`. They open
  the connections page.
- A reconnect that pins the same assistant. Today a partner starts a new setup.
- Server-side retry of an uncertain send. The partner repeats the same request.
- Live qualification of transport retention and backup policy. Use synthetic data until verified.
- Providers other than Dot, Grok Bot and Muse.

## Muse

Register [Muse polling](mcp/muse-polling.md) on the customer's own OAuth
connection with both `relay:events` and `relay:mcp`. The customer selects the
exact Muse identity on the existing connect page and consents to private drafts.
An events-only grant, paused/disconnected polling, expired/revoked grant,
changed address or excluded private-inbox sender is not eligible. The API's
`assistants` flag remains off by default; this provider addition does not enable it.
OAuth Events must also be enabled and available for discovery, pairing and new
questions. Pausing/disconnecting polling or turning Events off leaves existing
drafts reviewable through the same owner, live grant and exact inbox binding.

Optionally enable its sequence hint after separate owner consent and install the
credential-free hook. Partner questions enter the same durable inbox as other
messages, advancing eligible hints without exposing question content. Workers
read `get_recent_events` and `get_event` with `response_format:"muse-v1"`.
Upgraded workers also send `private_drafts:true` to `get_event` and require its
top-level acknowledgment. Older workers receive an error for partner questions
before any reply route is returned; they retain their pre-page cursor and retry
after updating. The event remains unanswered and available for replay.

`get_event.privateDraft` is server-verified metadata for this owner's private
inbox and this exact pending request/connection. It includes `requestId`, `live`,
`consent:"owner-connected"` and `responsePrefix`. The reply route points only to
the owner's private inbox. The worker writes a draft with that prefix and takes
no other action; the owner must still approve the exact text before the partner
can read it. Ordinary replyConsent/replyMode remain unchanged. Forged envelopes,
wrong inboxes, other bindings, cancelled or expired requests grant no draft authority.

Update existing Muse worker prompts using the cutover procedure in
[muse-response-cleanup.md](mcp/muse-response-cleanup.md). Do not reconnect or reset
the event cursor just to update a prompt. A missing or incompatible format
acknowledgment stops the worker. No live Muse partner round trip is claimed by
the local tests.
